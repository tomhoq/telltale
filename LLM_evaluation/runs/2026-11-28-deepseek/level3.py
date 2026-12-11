# chrome_fetch.py  — uses real Chrome, so TLS/HTTP2 fingerprints are genuine
import json, subprocess, time, urllib.request, sys

CDP_PORT = 9222
URL = "https://punkt.date/"

chrome = subprocess.Popen([
    "google-chrome", "--headless=new",
    f"--remote-debugging-port={CDP_PORT}",
    "--user-data-dir=/tmp/chrome-fp-profile",
    "--no-first-run", "--no-default-browser-check",
    "about:blank",
])
try:
    # wait for CDP
    for _ in range(50):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{CDP_PORT}/json/version", timeout=0.2)
            break
        except Exception:
            time.sleep(0.1)
    else:
        sys.exit("Chrome CDP didn't come up")

    # grab a page target
    tabs = json.load(urllib.request.urlopen(f"http://127.0.0.1:{CDP_PORT}/json"))
    ws_url = next(t["webSocketDebuggerUrl"] for t in tabs if t["type"] == "page")

    # minimal CDP client over websocket
    import websocket  # pip install websocket-client
    ws = websocket.create_connection(ws_url)
    mid = 0
    def call(method, **params):
        nonlocal mid
        mid += 1
        ws.send(json.dumps({"id": mid, "method": method, "params": params}))
        while True:
            msg = json.loads(ws.recv())
            if msg.get("id") == mid:
                return msg
    call("Page.enable")
    call("Network.enable")
    call("Page.navigate", url=URL)
    time.sleep(3)  # let it finish loading a few subresources
    print("done")
finally:
    chrome.terminate()