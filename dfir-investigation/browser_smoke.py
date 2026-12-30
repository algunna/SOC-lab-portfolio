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
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                assert not errors and not external,(errors,external)
                page.screenshot(path=output/(label+".png"),full_page=True)
                page.close()
            browser.close()
    print("Desktop and mobile Chromium report checks passed.")

if __name__=="__main__":main()
