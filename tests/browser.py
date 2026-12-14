"""Playwright against the local demo. Never mutates a cluster-mode gateway."""

from __future__ import annotations

import json
import os
from pathlib import Path
from urllib.request import urlopen
from uuid import uuid4

from playwright.sync_api import expect, sync_playwright

BASE = "http://127.0.0.1:" + str(int(os.environ.get("KS_DEMO_PORT", "8090")))
SIZES = [
    (320, 568),
    (360, 640),
    (375, 667),
    (390, 844),
    (393, 852),
    (412, 915),
    (430, 932),
    (480, 850),
    (540, 960),
    (600, 840),
    (768, 1024),
    (820, 1180),
    (1024, 1366),
    (568, 320),
    (640, 360),
    (740, 360),
    (844, 390),
    (932, 430),
    (1024, 768),
    (1280, 720),
    (1366, 768),
    (1440, 900),
    (1920, 1080),
    (2560, 1440),
]


def run() -> None:
    with urlopen(BASE + "/api/v1/session", timeout=8) as resp:
        if json.load(resp)["mode"] != "demo":
            raise RuntimeError("only an isolated demo may be tested")
    with sync_playwright() as p:
        b = p.chromium.launch(args=["--disable-dev-shm-usage", "--disable-gpu"])
        page = b.new_page(viewport={"width": 1440, "height": 900})
        page.set_default_timeout(30000)
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on(
            "response",
            lambda res: errors.append(str(res.status) + " " + res.url) if res.status >= 400 else None,
        )
        page.goto(BASE)
        page.locator("html.ready").wait_for()
        expect(page.locator("nav a:last-child")).to_have_css("opacity", "1", timeout=70000)
        assert page.evaluate(
            "document.documentElement.classList.contains('ready') && document.querySelectorAll('img.layer').length===19 && Array.from(document.images).every(i=>i.naturalWidth===2688)"
        )
        assert page.evaluate(
            "getComputedStyle(document.querySelector('nav a:last-child')).opacity==='1'"
        )
        assert page.evaluate('document.fonts.check("500 12px Jost")')
        assert page.evaluate("new Set(Array.from(document.images,i=>i.src)).size") == 13

        def shot(name: str) -> None:
            if os.getenv("KS_SHOTS"):
                d = Path(os.environ["KS_SHOTS"])
                d.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(d / (name + ".jpg")), quality=90, timeout=50000)

        shot("monastery")

        def seek(progress: float) -> None:
            page.evaluate(
                "x=>scrollTo(0,(document.documentElement.scrollHeight-innerHeight)*x)", progress
            )
            page.evaluate(
                "()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)))"
            )

        seek(0.425)
        shot("arch")
        seek(1)
        assert page.evaluate("document.querySelector('[data-layer=flags]').style.opacity==='1'")
        shot("gate")
        seek(0)
        assert page.evaluate("document.querySelector('[data-layer=flags]').style.opacity==='0'")
        for w, h in SIZES:
            page.set_viewport_size({"width": w, "height": h})
            result = page.evaluate("""() => [document.documentElement.scrollWidth<=innerWidth,
               Array.from(document.querySelectorAll('nav a')).every(a=>{const r=a.getBoundingClientRect();return r.left>=-.5&&r.right<=innerWidth+.5&&r.height>=24&&r.width>=24&&parseFloat(getComputedStyle(a).fontSize)>=11}),document.querySelector('.stage').clientWidth===innerWidth]""")
            assert all(result), (w, h, result)
        print(
            "19 layers, 13 images, both scroll directions and",
            len(SIZES),
            "viewport layout checks passed",
        )
        page.set_viewport_size({"width": 390, "height": 844})
        page.emulate_media(reduced_motion="reduce")
        page.locator("html:not(.lenis)").wait_for()
        assert page.evaluate(
            '!document.documentElement.classList.contains("lenis") && document.documentElement.scrollHeight===innerHeight'
        )
        shot("reduced")
        page.locator("nav.nav a[href='#/overview']").click()
        page.wait_for_selector(".score-panel")
        page.wait_for_selector(".live:not(.paused)")
        shot("mobile")
        page.set_viewport_size({"width": 1440, "height": 900})
        page.emulate_media(reduced_motion="no-preference")
        page.wait_for_selector(".feed-row")
        shot("overview")
        page.locator(".feed-row").first.click()
        page.wait_for_selector(".detail-body dl")
        writes = []

        def track_write(request) -> None:
            if request.method not in ("GET", "HEAD", "OPTIONS"):
                writes.append(request.method)

        page.on("request", track_write)
        page.get_by_role("button", name="Impact", exact=True).click()
        panel = page.locator(".impact-preview")
        panel.wait_for()
        expect(panel.locator(".impact-observations b")).to_have_text(["5", "5", "4"])
        for tier in ("alert", "restrict", "terminate", "quarantine"):
            panel.locator(".impact-tiers button", has_text=tier).click()
            panel.locator(".tier-" + tier).wait_for()
        expect(panel).to_contain_text("does not evict")
        shot("impact")
        page.set_viewport_size({"width": 360, "height": 800})
        assert panel.evaluate("el => el.scrollWidth <= el.clientWidth && el.clientWidth <= innerWidth")
        shot("impact-mobile")
        page.set_viewport_size({"width": 1440, "height": 900})
        page.get_by_role("button", name="Override", exact=True).click()
        dialog = page.locator(".modal")
        dialog.get_by_label("Response tier").select_option("quarantine")
        dialog.locator(".tier-quarantine").wait_for()
        dialog.get_by_role("button", name="Cancel").click()
        dialog.wait_for(state="hidden")
        # A malformed successful response is an unknown impact, never zero.
        page.route("**/impact", lambda r: r.fulfill(status=200, json={"workload_pods": 0}))
        panel.get_by_label("Refresh impact").click()
        page.get_by_text("Impact unknown.", exact=False).wait_for()
        page.get_by_role("button", name="Override", exact=True).click()
        dialog.get_by_label("Response tier").select_option("quarantine")
        dialog.locator("textarea").fill("Read only preview check")
        dialog.get_by_text("Impact unavailable.", exact=False).wait_for()
        expect(dialog.get_by_role("button", name="Confirm")).to_be_disabled()
        dialog.get_by_role("button", name="Cancel").click()
        dialog.wait_for(state="hidden")
        page.unroute("**/impact")
        page.locator(".detail-body").get_by_role("button", name="Retry").click()
        panel.wait_for()
        assert not writes, writes
        page.remove_listener("request", track_write)
        print("Read-only impact tiers, synthetic counts, mobile, malformed reply and recovery passed")
        for title in ("Event chain", "Processes", "Network", "Files", "Summary"):
            page.get_by_role("button", name=title, exact=True).click()
        page.get_by_role("button", name="Acknowledge", exact=True).click()
        page.get_by_role("button", name="Confirm").click()
        page.wait_for_selector(".modal", state="hidden")
        page.get_by_role("button", name="Close", exact=True).click()

        def go(route: str) -> None:
            page.locator(f'.side nav a[href="#/{route}"]').click()

        go("threats")
        page.locator(".alerts").wait_for()
        page.get_by_label("Severity", exact=True).select_option("High")
        page.wait_for_selector(".alerts .High")
        page.get_by_label("Search threats").fill("NoMatchingPodHere")
        page.get_by_text("No matching alerts.").wait_for()
        page.get_by_role("button", name="Clear", exact=True).click()
        page.wait_for_selector(".alerts tbody tr")
        go("matrix")
        page.locator(".tech-tile").first.click()
        page.get_by_text("Related alerts").wait_for()
        page.keyboard.press("Escape")
        page.wait_for_selector(".matrix-detail", state="hidden")
        go("profiles")
        page.wait_for_selector(".profile-scores")
        page.wait_for_selector(".network-graph")
        page.locator(".profile-items button").nth(1).click()
        page.wait_for_selector(".process-tree")
        go("reports")
        page.get_by_role("button", name="Toggle theme").click()
        page.locator("html[data-theme=dark]").wait_for()
        assert page.evaluate("document.documentElement.dataset.theme==='dark'")
        for fmt in ("CSV", "PDF"):
            with page.expect_download() as download:
                page.get_by_role("button", name="Export " + fmt).click()
            assert (
                download.value.suggested_filename.endswith("." + fmt.lower())
                and not download.value.failure()
            )
        go("rules")
        page.get_by_role("button", name="Create rule").click()
        id = "browser-" + uuid4().hex[:8]
        page.get_by_label("Rule ID", exact=True).fill(id)
        page.get_by_label("Name", exact=True).fill("Browser check")
        page.get_by_label("Condition", exact=True).fill("evt.type = fork")
        page.get_by_label("Alert description").fill("Fixture only")
        page.get_by_role("button", name="Save rule").click()
        page.wait_for_selector(".modal", state="hidden")
        page.get_by_text(id, exact=False).click()
        page.get_by_role("button", name="Edit rule").click()
        page.get_by_role("button", name="Delete rule").click()
        page.get_by_role("button", name="Delete", exact=True).click()
        page.wait_for_selector(".modal", state="hidden")
        assert page.evaluate('Object.keys(localStorage).every(k=>k==="ks-theme")')
        for view in ["overview", "threats", "profiles", "matrix", "reports", "rules"]:
            page.set_viewport_size({"width": 360, "height": 800})
            page.goto(BASE + "/#/" + view)
            page.wait_for_selector(".content .surface")
            assert page.evaluate("document.documentElement.scrollWidth<=innerWidth"), view
        b.close()
        assert not errors, errors
        print(
            "Console navigation, triage, filtering, WebSocket, matrix, profile, exports, theme, rule CRUD and small screens passed"
        )


if __name__ == "__main__":
    run()
