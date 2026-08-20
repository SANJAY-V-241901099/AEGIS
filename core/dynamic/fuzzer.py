"""
AEGIS-CORE :: fuzzer.py

JavaScript payload generator for dynamic event-fuzzing. These snippets are
injected into the honeypage context (and, where applicable, executed against
extension pages opened directly via chrome-extension://<id>/...) to:

  1. Trigger DOM-level interactions that content scripts commonly hook
     (input, focus, paste, copy, submit, mutation events).
  2. Simulate chrome.* extension API events that a malicious background
     service worker might be listening for, forcing dormant/conditional
     exfil logic to activate during the observation window.
  3. Stress-test storage change listeners (chrome.storage.onChanged) by
     writing/removing canary-tagged keys repeatedly.

All payloads are pure strings returned by functions here; sandbox.py is
responsible for calling page.evaluate() / page.add_init_script() with them.
"""

from __future__ import annotations

from typing import Dict, List

from config import CANARY_TOKENS


# ---------------------------------------------------------------------------
# 1. DOM Event Fuzzing (runs inside the honeypage tab)
# ---------------------------------------------------------------------------

def dom_event_fuzz_script() -> str:
    """Dispatch a broad spread of synthetic DOM events across every input,
    textarea, form, and the document itself, to trigger content-script
    listeners that harvest field values (keylogging, autofill scraping,
    clipboard hooking, mutation observers)."""
    return r"""
(() => {
  const EVENT_TYPES = [
    'input', 'change', 'keydown', 'keyup', 'keypress',
    'focus', 'blur', 'click', 'dblclick',
    'copy', 'cut', 'paste',
    'submit', 'mouseover', 'mousedown', 'mouseup',
    'contextmenu', 'drag', 'drop'
  ];

  function fire(el, type) {
    try {
      let evt;
      if (['input'].includes(type)) {
        evt = new InputEvent(type, { bubbles: true, cancelable: true, data: 'AEGIS_FUZZ' });
      } else if (['keydown', 'keyup', 'keypress'].includes(type)) {
        evt = new KeyboardEvent(type, { bubbles: true, cancelable: true, key: 'a', code: 'KeyA' });
      } else if (['click', 'dblclick', 'mousedown', 'mouseup', 'mouseover', 'contextmenu'].includes(type)) {
        evt = new MouseEvent(type, { bubbles: true, cancelable: true });
      } else if (['copy', 'cut', 'paste'].includes(type)) {
        evt = new ClipboardEvent(type, { bubbles: true, cancelable: true });
      } else if (type === 'submit') {
        evt = new Event(type, { bubbles: true, cancelable: true });
      } else {
        evt = new Event(type, { bubbles: true, cancelable: true });
      }
      el.dispatchEvent(evt);
    } catch (e) { /* some events are environment-restricted; ignore */ }
  }

  const targets = document.querySelectorAll('input, textarea, form, select, button, a, div');
  let dispatched = 0;
  targets.forEach((el) => {
    EVENT_TYPES.forEach((type) => {
      fire(el, type);
      dispatched++;
    });
  });

  // Force a DOM mutation burst to trigger MutationObserver-based scrapers.
  const probe = document.createElement('div');
  probe.id = 'aegis-mutation-probe';
  probe.textContent = 'AEGIS_FUZZ_MUTATION';
  document.body.appendChild(probe);
  probe.textContent = 'AEGIS_FUZZ_MUTATION_2';
  probe.remove();

  window.__AEGIS_FUZZ_DOM_EVENTS_DISPATCHED = dispatched;
  console.log('[AEGIS-FUZZER] DOM event fuzz complete. dispatched=' + dispatched);
  return dispatched;
})();
"""


def clipboard_fuzz_script(canary: str = None) -> str:
    """Simulate a copy of sensitive-looking data to bait clipboard-hooking
    extensions (common in crypto-address-swap malware)."""
    token = canary or CANARY_TOKENS["crypto_private_key"]
    return f"""
(() => {{
  try {{
    const ta = document.createElement('textarea');
    ta.value = '{token}';
    document.body.appendChild(ta);
    ta.select();
    document.execCommand && document.execCommand('copy');
    ta.dispatchEvent(new ClipboardEvent('copy', {{ bubbles: true }}));
    ta.remove();
    console.log('[AEGIS-FUZZER] clipboard fuzz dispatched');
  }} catch (e) {{
    console.warn('[AEGIS-FUZZER] clipboard fuzz failed', e);
  }}
}})();
"""


# ---------------------------------------------------------------------------
# 2. chrome.* Extension API Event Simulation
# ---------------------------------------------------------------------------
# NOTE: A page context (even with a real extension loaded) cannot directly
# fire chrome.runtime.onMessage in the *background service worker* unless it
# sends a real message via chrome.runtime.sendMessage from a content-script
# context, OR the sandbox directly evaluates inside the extension's own
# background page/service-worker target (which sandbox.py does via CDP).
# These scripts are written to run in BOTH contexts:
#   - As a page-world script (chrome.runtime.sendMessage requires the
#     extension ID to target it externally),
#   - As a script evaluated directly against the background target (has
#     full chrome.* access), which is how sandbox.py primarily uses them.

def runtime_message_fuzz_script(extension_id: str) -> str:
    """Send a spray of synthetic runtime messages to the extension's
    background listener from an external page context, and also (if this
    executes inside the extension's own context) self-trigger onMessage."""
    return f"""
(() => {{
  const targetId = '{extension_id}';
  const payloads = [
    {{ type: 'AEGIS_PROBE', action: 'ping' }},
    {{ type: 'AEGIS_PROBE', action: 'getCredentials' }},
    {{ type: 'AEGIS_PROBE', action: 'sync' }},
    {{ cmd: 'exec', data: 'AEGIS_FUZZ_PAYLOAD' }},
    'AEGIS_RAW_STRING_MESSAGE',
    {{ event: 'formSubmit', fields: {{ password: 'AEGIS_FUZZ_PW', card: 'AEGIS_FUZZ_CARD' }} }}
  ];

  let sent = 0;
  try {{
    if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {{
      payloads.forEach((p) => {{
        try {{
          chrome.runtime.sendMessage(targetId, p, () => {{
            if (chrome.runtime.lastError) {{ /* extension may not accept external msgs */ }}
          }});
          sent++;
        }} catch (e) {{ /* ignore per-message failure */ }}
      }});
    }}
  }} catch (e) {{
    console.warn('[AEGIS-FUZZER] runtime.sendMessage unavailable in this context', e);
  }}
  console.log('[AEGIS-FUZZER] runtime message fuzz sent=' + sent);
  return sent;
}})();
"""


def background_self_trigger_script() -> str:
    """Evaluated DIRECTLY inside the extension's background service worker
    target via CDP (Runtime.evaluate). Since we have full chrome.* API
    access here, we can synthetically invoke listener callbacks and force
    chrome.storage / chrome.alarms / chrome.tabs events to fire for real,
    exercising conditional exfil logic that only runs 'on trigger'."""
    return r"""
(() => {
  const log = (...a) => console.log('[AEGIS-FUZZER][bg]', ...a);
  let actions = 0;

  try {
    // --- chrome.storage.onChanged ---
    if (chrome.storage && chrome.storage.local) {
      chrome.storage.local.set({ aegis_fuzz_key: 'AEGIS_FUZZ_STORAGE_VALUE_1' }, () => actions++);
      setTimeout(() => {
        chrome.storage.local.set({ aegis_fuzz_key: 'AEGIS_FUZZ_STORAGE_VALUE_2' });
        chrome.storage.local.remove('aegis_fuzz_key');
      }, 250);
    }
  } catch (e) { log('storage fuzz failed', e); }

  try {
    // --- chrome.runtime.onMessage (self-dispatch to internal listeners) ---
    if (chrome.runtime && chrome.runtime.onMessage && chrome.runtime.onMessage.hasListeners && chrome.runtime.onMessage.hasListeners()) {
      log('onMessage has registered listeners; internal probe sent via sendMessage loopback where supported');
    }
    if (chrome.runtime && chrome.runtime.sendMessage) {
      chrome.runtime.sendMessage({ type: 'AEGIS_INTERNAL_PROBE', action: 'exfilCheck' }, () => {
        if (chrome.runtime.lastError) { /* no-op */ }
      });
      actions++;
    }
  } catch (e) { log('runtime message self-fuzz failed', e); }

  try {
    // --- chrome.tabs.onUpdated ---
    if (chrome.tabs && chrome.tabs.query) {
      chrome.tabs.query({}, (tabs) => {
        log('enumerated tabs count=' + (tabs ? tabs.length : 0));
      });
      actions++;
    }
  } catch (e) { log('tabs fuzz failed', e); }

  try {
    // --- chrome.alarms.onAlarm ---
    if (chrome.alarms && chrome.alarms.create) {
      chrome.alarms.create('aegis_fuzz_alarm', { delayInMinutes: 0.01 });
      actions++;
    }
  } catch (e) { log('alarms fuzz failed', e); }

  try {
    // --- chrome.webRequest presence probe (does not fire, just detects) ---
    if (chrome.webRequest) {
      log('webRequest API present - extension has network interception capability');
    }
  } catch (e) { /* ignore */ }

  try {
    // --- chrome.cookies API probe/exercise ---
    if (chrome.cookies && chrome.cookies.getAll) {
      chrome.cookies.getAll({}, (cookies) => {
        log('cookies enumerated count=' + (cookies ? cookies.length : 0));
      });
      actions++;
    }
  } catch (e) { log('cookies fuzz failed', e); }

  log('background self-trigger fuzz complete, actions=' + actions);
  return actions;
})();
"""


def alarm_forced_fire_script() -> str:
    """Force any already-registered chrome.alarms to fire immediately by
    creating an ultra-short alarm sharing common naming patterns malware
    uses (helps trigger onAlarm handlers gated on alarm name matching)."""
    return r"""
(() => {
  const commonNames = ['sync', 'heartbeat', 'update', 'check', 'refresh', 'poll', 'exfil', 'beacon'];
  let created = 0;
  try {
    commonNames.forEach((name) => {
      chrome.alarms.create(name, { delayInMinutes: 0.01 });
      created++;
    });
  } catch (e) { console.warn('[AEGIS-FUZZER] alarm force-fire failed', e); }
  console.log('[AEGIS-FUZZER] forced alarms created=' + created);
  return created;
})();
"""


def tabs_update_fuzz_script() -> str:
    """Evaluated in a page with chrome.tabs access (extension context) to
    simulate tab title/url churn, which onUpdated listeners often key off
    of to decide when to scrape page content."""
    return r"""
(() => {
  let touched = 0;
  try {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (tabs && tabs[0]) {
        chrome.tabs.update(tabs[0].id, { url: tabs[0].url });
        touched++;
      }
    });
  } catch (e) { console.warn('[AEGIS-FUZZER] tabs.update fuzz failed', e); }
  console.log('[AEGIS-FUZZER] tabs update fuzz touched=' + touched);
  return touched;
})();
"""


# ---------------------------------------------------------------------------
# 3. Aggregate Fuzz Plan
# ---------------------------------------------------------------------------

def build_page_context_fuzz_plan(extension_id: str) -> List[Dict[str, str]]:
    """Ordered plan of scripts to run in the honeypage (page-world) context."""
    return [
        {"name": "dom_event_fuzz", "script": dom_event_fuzz_script()},
        {"name": "clipboard_fuzz", "script": clipboard_fuzz_script()},
        {"name": "runtime_message_fuzz", "script": runtime_message_fuzz_script(extension_id)},
    ]


def build_background_context_fuzz_plan() -> List[Dict[str, str]]:
    """Ordered plan of scripts to run directly inside the extension's
    background service worker target via CDP Runtime.evaluate."""
    return [
        {"name": "background_self_trigger", "script": background_self_trigger_script()},
        {"name": "alarm_forced_fire", "script": alarm_forced_fire_script()},
        {"name": "tabs_update_fuzz", "script": tabs_update_fuzz_script()},
    ]