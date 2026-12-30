"""Optional actual-browser smoke of a generated synthetic dashboard (no live services)."""
import argparse
import json
import shutil
from pathlib import Path

from playwright.sync_api import sync_playwright


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("replay_dir", type=Path)
    parser.add_argument("--screenshots", type=Path, required=True)
    parser.add_argument("--chrome", default=shutil.which("google-chrome") or shutil.which("chromium"))
    args = parser.parse_args()
    if not args.chrome:
        parser.error("Chrome/Chromium executable required")
    report = json.loads((args.replay_dir / "fusion-report.json").read_text())
    summary = json.loads((args.replay_dir / "summary.json").read_text())
    snapshot = json.loads((args.replay_dir / "command-center.json").read_text())
    args.screenshots.mkdir(exist_ok=False, parents=True)
    path = (args.replay_dir / "dashboard.html").resolve().as_uri()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=args.chrome, headless=True)
        for name, width, height in (("desktop", 1280, 900), ("mobile", 390, 844)):
            context = browser.new_context(viewport={"width": width, "height": height},
                                          is_mobile=name == "mobile", has_touch=name == "mobile")
            page = context.new_page()
            errors, remote = [], []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.on("request", lambda request: remote.append(request.url) if request.url != path else None)
            page.goto(path, wait_until="load")
            assert page.title() == "GSOC Fusion Center — offline training"
            assert page.locator("article").count() == summary["findings"]
            assert page.locator("#report-sha256").inner_text() == summary["report_sha256"]
            assert [int(v) for v in page.locator(".metric strong").all_inner_texts()] == [
                summary[k] for k in ("records", "findings", "soc_candidates", "official_cases")]
            assert page.get_by_role("heading", name=f"Coverage and uncertainty ({summary['coverage_notes']})").is_visible()
            for candidate in snapshot["candidates"]:
                assert page.get_by_text(candidate["candidate_id"], exact=True).count() >= 1
            first = page.locator("article details").first
            first.locator("summary").click()
            assert first.evaluate("(e) => e.open")
            assert first.locator("code").inner_text() == report["findings"][0]["evidence"][0]["sha256"]
            # Use an exact selector for the archive's own disclosure, not its nested hashes.
            archive = page.locator("section.suppressed > details")
            archive.locator(":scope > summary").click()
            assert archive.evaluate("(e) => e.open")
            assert archive.locator("tbody > tr").count() == summary["records"]
            # Evidence tables may scroll within their explicit regions; the whole viewport must not.
            assert page.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1")
            if name == "mobile":
                assert page.locator("article .mobile-label").first.is_visible()
                assert page.locator("article .scroll").first.evaluate("(e) => e.scrollWidth <= e.clientWidth + 1")
            assert not errors, errors
            assert not remote, remote
            archive.locator(":scope > summary").click()
            page.evaluate("window.scrollTo(0, 0)")
            page.screenshot(path=str(args.screenshots / f"{name}.png"))
            page.locator("article").first.scroll_into_view_if_needed()
            page.screenshot(path=str(args.screenshots / f"{name}-evidence.png"))
            print(f"PASS {name} {width}x{height}: metrics, hashes, candidate IDs, disclosure, viewport, no remote requests")
            context.close()
        browser.close()


if __name__ == "__main__":
    main()
