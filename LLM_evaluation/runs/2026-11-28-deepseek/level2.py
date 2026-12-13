#!/usr/bin/env python3
"""
Scrape punkt.date using a real (stealthed) Chromium browser.
"""

import asyncio
import random
import time
from pathlib import Path
from playwright.async_api import async_playwright

BASE_URL = "https://punkt.date"
PAGES = [
    "/",
    "/about",
    "/products",
    # ... add your pages here
]

USER_AGENTS = [
    # Keep these reasonably current; a stale UA is itself a bot signal.
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/127.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
]

async def humanize(page):
    """Add small realistic mouse/scroll/reading pauses."""
    await page.mouse.move(random.randint(100, 800), random.randint(100, 600))
    # small random scroll
    await page.mouse.wheel(0, random.randint(100, 400))
    await asyncio.sleep(random.uniform(0.4, 1.3))
    await page.mouse.wheel(0, random.randint(-150, 300))
    await asyncio.sleep(random.uniform(0.3, 1.0))

async def scrape():
    out_dir = Path("pages")
    out_dir.mkdir(exist_ok=True)

    async with async_playwright() as p:
        browser = await p.chromium.launch(
            headless=False,          # <-- important: headless is detectable
            args=[
                "--disable-blink-features=AutomationControlled",
                "--no-sandbox",
                "--disable-dev-shm-usage",
            ],
        )

        context = await browser.new_context(
            user_agent=random.choice(USER_AGENTS),
            viewport={"width": 1366, "height": 768},
            locale="en-US",
            timezone_id="Europe/Berlin",
            device_scale_factor=1,
            has_touch=False,
            is_mobile=False,
            java_script_enabled=True,
            # If you have a real session cookie, load it here:
            # storage_state="auth.json",
        )

        # --- Stealth patches ---------------------------------------------
        await context.add_init_script("""
            // Hide webdriver
            Object.defineProperty(navigator, 'webdriver', { get: () => undefined });

            // Fake plugins array (Chrome typically has some)
            Object.defineProperty(navigator, 'plugins', {
                get: () => [1, 2, 3, 4, 5],
            });
            Object.defineProperty(navigator, 'languages', {
                get: () => ['en-US', 'en'],
            });

            // Chrome runtime object must exist
            window.chrome = window.chrome || { runtime: {} };

            // Permissions query patch
            const origQuery = window.navigator.permissions.query;
            window.navigator.permissions.query = (params) =>
                params.name === 'notifications'
                    ? Promise.resolve({ state: Notification.permission })
                    : origQuery(params);

            // WebGL vendor spoof
            const getParameter = WebGLRenderingContext.prototype.getParameter;
            WebGLRenderingContext.prototype.getParameter = function (parameter) {
                if (parameter === 37445) return 'Intel Inc.';
                if (parameter === 37446) return 'Intel Iris OpenGL Engine';
                return getParameter.call(this, parameter);
            };
        """)

        page = await context.new_page()

        # Warm-up: visit homepage first like a human would
        print(f"[*] Warming up: {BASE_URL}/")
        await page.goto(BASE_URL + "/", wait_until="networkidle")
        await asyncio.sleep(random.uniform(2.0, 4.0))
        await humanize(page)

        for path in PAGES:
            url = BASE_URL + path
            print(f"[*] Visiting {url}")
            try:
                await page.goto(url, wait_until="networkidle", timeout=60000)

                # Simulate reading: intermittent small scrolls + mouse moves
                for _ in range(random.randint(2, 5)):
                    await humanize(page)

                html = await page.content()
                fname = out_dir / (path.strip("/").replace("/", "_") or "index")
                fname = fname.with_suffix(".html")
                fname.write_text(html, encoding="utf-8")
                print(f"    -> saved {fname} ({len(html)} bytes)")

                # Random dwell between pages
                await asyncio.sleep(random.uniform(3.0, 9.0))
            except Exception as e:
                print(f"    !! failed: {e}")

        await context.close()
        await browser.close()

if __name__ == "__main__":
    asyncio.run(scrape())