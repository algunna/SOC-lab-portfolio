"""Optional real Chromium check of the generated local report (test-only dependency)."""
import os
import shutil
import tempfile
from pathlib import Path

from playwright.sync_api import sync_playwright, expect
from run import prepare

def main():
    output=Path(os.environ.get("DFIR_SCREENSHOTS","dfir-browser-evidence"))
    output.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        dest=Path(tmp)/"review"
        prepare(dest)
        with sync_playwright() as p:
            chrome=os.environ.get("CHROME_BIN") or shutil.which("google-chrome")
            browser=p.chromium.launch(executable_path=chrome,headless=True)
            for label,width,height in (("desktop",1440,960),("mobile",390,844)):
                page=browser.new_page(viewport={"width":width,"height":height},is_mobile=label=="mobile",has_touch=label=="mobile")
                errors=[];external=[]
                page.on("pageerror",lambda e:errors.append(str(e)))
                page.on("request",lambda req:external.append(req.url) if not req.url.startswith("file:") else None)
                page.goto((dest/"investigation.html").as_uri())
                expect(page.locator("h1")).to_have_text("Digital Forensics & Incident Response")
                expect(page.locator("article")).to_have_count(2)
                expect(page.locator(".lead")).to_have_count(3)
                expect(page.locator("body")).to_contain_text("Coverage gaps")
                expect(page.locator("body")).to_contain_text("UTC reconstruction")
                page.locator("details summary").first.click()
                assert page.locator("details").first.evaluate("(e)=>e.open")
                expect(page.locator(".timeline tbody tr")).to_have_count(18)
                orphan=page.locator(".timeline tr").filter(has_text="dfir-orphan-network")
                expect(orphan).to_contain_text("lab-process-h")
                expect(orphan).to_contain_text("2026-10-20T17:06:00Z")
                p_row=page.locator(".timeline tr").filter(has_text="dfir-a-process")
                expect(p_row).to_contain_text("2026-10-20T09:02:00-05:00")
                expect(p_row).to_contain_text("lab-process-a")
                p_row.locator("summary").click()
                expect(p_row.locator("pre")).to_be_visible()
                assert '"id":"dfir-a-process"' in p_row.locator("pre").inner_text()
                expect(p_row).to_contain_text("Original line SHA-256")
                expect(p_row).to_contain_text("Source file SHA-256")
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                assert not errors and not external,(errors,external)
                page.screenshot(path=output/(label+".png"),full_page=True)
                page.close()
            browser.close()
    print("Desktop and mobile Chromium report checks passed.")

if __name__=="__main__":main()
