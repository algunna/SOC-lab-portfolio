"""Optional real Chromium smoke test; browser/runtime are test-only, not app dependencies."""
import json
import os
import shutil
import threading
from pathlib import Path

from playwright.sync_api import sync_playwright, expect
from server import LocalServer
from engine import Engine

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
                expect(page.locator("#finding .mobile-label").first).to_be_visible()
                assert page.locator("#finding .table-wrap").evaluate("(e)=>e.scrollWidth<=e.clientWidth+1")
                page.screenshot(path=output / "mobile.png", full_page=True)
                assert not errors and not external, (errors, external)
                browser.close()
                print("Chromium console smoke test passed (desktop/mobile, stream, review and escalation).")
        finally:
            server.shutdown()
            t.join()
    adversarial(output)


def adversarial(output):
    class Clock:
        at=0
        def __call__(self): return self.at
    clock=Clock(); engine=Engine(clock)
    with LocalServer(0,engine) as server:
        worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
        try:
            engine.start("mixed",1)
            clock.at=6.4;engine.tick()
            first_run=engine.snapshot()["id"]
            with sync_playwright() as p:
                chrome=os.environ.get("CHROME_BIN") or shutil.which("google-chrome")
                browser=p.chromium.launch(executable_path=chrome, headless=True)
                page=browser.new_page(viewport={"width":390,"height":844},is_mobile=True,has_touch=True)
                page.on("dialog",lambda dialog:dialog.accept())
                page.goto(server.origin)
                late=page.locator('[data-case-key="FUS-01:lab-02-login"]')
                late.click()
                page.locator("#rationale").fill("Draft from before the delayed grant.")
                clock.at=7.2;engine.tick()
                expect(page.locator("#ack")).to_be_visible()
                expect(page.locator("#save")).to_be_disabled()
                page.locator("#ack").click()
                expect(page.locator("#rationale")).to_have_value("")
                expect(page.locator("#review-version")).to_contain_text("needs evidence")
                assert page.locator('#action option[value="status:escalated"]').evaluate("e=>e.disabled")
                page.screenshot(path=output/"mobile-reassessment.png",full_page=True)
                # Another local client replaces the run and receives the same finding key + v1
                first=page.locator('[data-case-key="FUS-01:lab-01-login"]')
                first.click();page.locator("#rationale").fill("Old shift draft must not reach new shift.")
                old_export=page.locator("#export").get_attribute("href")
                engine.stop(first_run);engine.start("identity",1,first_run)
                # Make the same finding available before the old tab sees the replacement.
                clock.at=10.5;engine.tick()
                expect(page.locator("#message")).to_contain_text("Shift changed")
                expect(page.locator("#rationale")).to_have_value("")
                expect(page.locator("#save")).to_be_disabled()
                assert page.request.get(server.origin+old_export).status==409
                first.click()
                # Hold an older poll until AFTER a successful write. It must not roll back UI.
                held=[]
                def delay(route):
                    if held:
                        route.continue_()
                        return
                    resp=route.fetch()
                    held.append((route,resp))
                page.route("**/api/state",delay)
                for _ in range(15):
                    if held:break
                    page.wait_for_timeout(150)
                assert held,"no polling request captured"
                page.locator("#action").select_option("status:investigating")
                page.locator("#rationale").fill("Fresh shift review with synthetic facts.")
                page.locator("#save").click()
                expect(page.locator("#review-version")).to_contain_text("investigating")
                route,response=held[0];route.fulfill(response=response)
                # Prevent a subsequent fresh poll from masking any stale-response rollback.
                page.unroute("**/api/state")
                page.wait_for_timeout(100)
                expect(page.locator("#review-version")).to_contain_text("investigating")
                expect(page.locator("#history")).to_contain_text("Fresh shift review")
                assert len(engine.snapshot()["cases"][0]["history"])==2
                # A physical phone is not implied by the touch-capable viewport.
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                browser.close()
                print("PASS adversarial browser: late evidence invalidates draft, replacement shift discards old draft, export pinned, delayed GET cannot roll back successful review.")
        finally:
            server.shutdown();worker.join()

if __name__ == "__main__":
    main()
