"""Optional real Chromium smoke test; browser/runtime are test-only, not app dependencies."""
import os
import shutil
import threading
from pathlib import Path

from playwright.sync_api import sync_playwright, expect
from server import LocalServer

def main():
    output = Path(os.environ.get("GSOC_SCREENSHOTS", "gsoc-browser-evidence"))
    output.mkdir(parents=True, exist_ok=True)
    with LocalServer(0) as server:
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            with sync_playwright() as p:
                chrome = os.environ.get("CHROME_BIN") or shutil.which("google-chrome")
                browser = p.chromium.launch(executable_path=chrome, headless=True)
                page = browser.new_page(viewport={"width": 1440, "height": 1000})
                errors, external = [], []
                page.on("pageerror", lambda exc: errors.append(str(exc)))
                page.on("request", lambda req: external.append(req.url) if not req.url.startswith(server.origin + "/") else None)
                page.on("dialog", lambda dialog: dialog.accept())
                page.goto(server.origin)
                expect(page.locator("#connection")).to_have_text("Local console connected")
                page.locator("#scenario").select_option("identity")
                page.locator("#speed").select_option("4")
                page.locator("#start").click()
                first = page.locator('[data-case-key="FUS-01:lab-01-login"]')
                expect(first).to_be_visible(timeout=10000)
                first.click()
                expect(page.locator("#finding")).to_contain_text("Evidence timeline")
                page.locator("#action").select_option("status:investigating")
                page.locator("#rationale").fill("Synthetic evidence merits coordinated review.")
                page.locator("#save").click()
                expect(page.locator("#review-version")).to_contain_text("investigating")
                page.locator("#action").select_option("status:escalated")
                page.locator("#rationale").fill("Training escalation only; more evidence needed.")
                page.locator("#save").click()
                expect(page.locator("#escalated")).to_have_text("1")
                expect(page.locator("#score")).to_contain_text("Final active", timeout=12000)
                expect(page.locator("#withdrawn")).to_have_text("1")
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                page.screenshot(path=output / "desktop.png", full_page=True)
                page.set_viewport_size({"width":390,"height":844})
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                expect(first).to_be_visible()
                page.screenshot(path=output / "mobile.png", full_page=True)
                assert not errors and not external, (errors, external)
                browser.close()
                print("Chromium console smoke test passed (desktop/mobile, stream, review and escalation).")
        finally:
            server.shutdown()
            t.join()

if __name__ == "__main__":
    main()
