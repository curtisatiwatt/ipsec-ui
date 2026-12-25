"""Makes docs/images from the demo panel. Run by tools/screenshots.sh, inside a Playwright container.

    screenshots.py http://127.0.0.1:5000 /out Europe/Berlin
"""
import base64
import pathlib
import sys

from playwright.sync_api import sync_playwright

BASE, OUT = sys.argv[1], pathlib.Path(sys.argv[2])
TIME_ZONE = sys.argv[3] if len(sys.argv) > 3 else "UTC"
DESKTOP, PHONE = {"width": 1280, "height": 800}, {"width": 390, "height": 780}
IPHONE = ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) "
          "Version/26.0 Mobile/15E148 Safari/604.1")

# Stand-ins for the fonts of a Mac or an iPhone, which a container does not have
FONTS = """:root, body { --tblr-font-sans-serif: Inter, "Noto Sans CJK SC", sans-serif; --tblr-font-monospace: "JetBrains Mono", monospace }"""

STYLE = """
* { box-sizing: border-box; margin: 0 }
body { display: inline-block; background: transparent; font: 13px Inter, sans-serif }
.stage { position: relative; padding: 56px 72px 64px; border-radius: 28px;
         background: radial-gradient(120% 120% at 0% 0%, #c4b5fd 0%, #ddd6fe 32%, #e0e7ff 62%, #cffafe 100%) }
.stage.dark { background: radial-gradient(120% 120% at 0% 0%, #4c1d95 0%, #2e1065 34%, #1e1b4b 66%, #083344 100%) }
.window { width: 1280px; border-radius: 14px; overflow: hidden; background: #fff; border: 1px solid rgba(120, 120, 140, .35) }
.stage .window { border: 0; box-shadow: 0 2px 6px rgba(20, 10, 60, .18), 0 28px 70px rgba(20, 10, 60, .34) }
.bar { height: 42px; display: flex; align-items: center; gap: 8px; padding: 0 16px; background: #eceaf3; color: #55506b }
.bar i { width: 12px; height: 12px; border-radius: 50%; background: #ff5f57 }
.bar i + i { background: #febc2e } .bar i + i + i { background: #28c840 }
.bar span { margin: 0 auto; transform: translateX(-26px); padding: 5px 22px; border-radius: 8px; background: #fff; min-width: 420px; text-align: center }
.dark .bar { background: #26223a; color: #b6b0cf } .dark .bar span { background: #17142a }
.window img { display: block; width: 1280px }
.phone { width: 318px; padding: 9px; border-radius: 46px; background: #0d0b16; box-shadow: 0 0 0 1px #4a4560, 0 24px 60px rgba(15, 5, 50, .45) }
.phone img { display: block; width: 300px; border-radius: 37px }
.hero { padding-right: 176px }
.hero .phone { position: absolute; right: 40px; bottom: 34px }
.phones { display: flex; gap: 44px; padding: 48px 64px }
.cards { display: flex; align-items: flex-start; gap: 36px; padding: 36px 44px }
.cards img { display: block; border-radius: 9px; box-shadow: 0 1px 3px rgba(20, 10, 60, .16), 0 14px 36px rgba(20, 10, 60, .2) }
.social { position: relative; width: 1280px; height: 640px; overflow: hidden; color: #fff;
          background: radial-gradient(120% 130% at 0% 0%, #5b21b6 0%, #2e1065 42%, #1e1b4b 74%, #083344 100%) }
.social .words { position: absolute; left: 72px; top: 128px; width: 440px }
.social .mark { width: 84px; height: 84px; margin-bottom: 30px }
.social h1 { font-size: 66px; letter-spacing: -2px; margin-bottom: 20px }
.social p { font-size: 27px; line-height: 1.42; color: #ddd6fe }
.social .window { position: absolute; left: 570px; top: 84px; transform: scale(.72); transform-origin: 0 0; border: 0; box-shadow: 0 30px 90px rgba(0, 0, 0, .55) }
.social .phone { position: absolute; right: 44px; bottom: -150px; transform: scale(.86); transform-origin: 100% 100% }
"""


# shown where someone shares a link to the repository: GitHub > Settings > Social preview
SOCIAL = """<div class="social"><div class="words">
  <svg class="mark" viewBox="0 0 32 32"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#845ef7"/><stop offset="1" stop-color="#5c7cfa"/></linearGradient></defs>
  <rect width="32" height="32" rx="9" fill="url(#g)"/><g transform="translate(6 6) scale(.8333)" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <path d="M12 3a12 12 0 0 0 8.5 3a12 12 0 0 1 -8.5 15a12 12 0 0 1 -8.5 -15a12 12 0 0 0 8.5 -3"/><path d="M11 11a1 1 0 1 0 2 0a1 1 0 1 0 -2 0"/><path d="M12 12l0 2.5"/></g></svg>
  <h1>ipsec-ui</h1><p>An IPsec VPN server with a web panel, in one container.</p></div>%s</div>"""


def data_url(png):
    return "data:image/png;base64," + base64.b64encode(png).decode()


def window(png, address="https://vpn.example.com:9500"):
    return '<div class="window"><div class="bar"><i></i><i></i><i></i><span>%s</span></div><img src="%s"></div>' % (address, data_url(png))


def phone(png):
    return '<div class="phone"><img src="%s"></div>' % data_url(png)


def card(png):
    return '<img src="%s" width="%d">' % (data_url(png), int.from_bytes(png[16:20], "big") // 2)


class Camera:
    def __init__(self, browser):
        self.browser = browser

    def visit(self, path, *, lang="en", dark=False, mobile=False, before=None, only=None):
        """One page as the visitor sees it, or the part of it `only` selects -> PNG, twice the size for sharp text."""
        context = self.browser.new_context(
            viewport=PHONE if mobile else DESKTOP, is_mobile=mobile, has_touch=mobile, device_scale_factor=2,
            user_agent=IPHONE if mobile else None,
            color_scheme="dark" if dark else "light", timezone_id=TIME_ZONE, reduced_motion="reduce", bypass_csp=True)
        page = context.new_page()
        page.goto("%s/language/%s?next=/login" % (BASE, lang))
        if not path.startswith("/setup/"):      # those work without a login
            page.fill("#username", "admin")
            page.fill("#password", "demo-password")
            page.click("button[type=submit]")
        page.goto(BASE + path)
        page.wait_for_load_state("networkidle")
        if before:
            before(page)
            page.wait_for_load_state("networkidle")
        page.add_style_tag(content=FONTS)
        # what the demo server cannot know: the address it pretends to have
        page.evaluate("""([from, to]) => document.querySelectorAll('input').forEach(i => { i.value = i.value.replace(from, to) })""",
                      [BASE, "https://vpn.example.com:9500"])
        page.evaluate("document.activeElement && document.activeElement.blur(); window.scrollTo(0, 0)")
        page.wait_for_timeout(300)
        png = (page.locator(only) if only else page).screenshot()
        self.link = page.evaluate("""(document.querySelector('input[value*="/setup/"]') || {}).value || ''""")
        context.close()
        return png

    def save(self, name, html, scale):
        """`scale`: about twice the size at which the README shows it."""
        page = self.browser.new_page(device_scale_factor=scale, viewport={"width": 1500, "height": 1100})
        page.set_content("<style>%s</style>%s" % (STYLE, html))
        page.wait_for_function("[...document.images].every(i => i.complete)")
        page.locator("body > div").screenshot(path=str(OUT / name), omit_background=True)
        page.close()
        print(name, (OUT / name).stat().st_size // 1024, "KB")


def main():
    with sync_playwright() as p:
        browser = p.chromium.launch()
        camera = Camera(browser)

        def link(page):
            if not page.query_selector('input[value*="/setup/"]'):
                page.click("form[action$='/link'] button")

        for lang, suffix in (("en", ""), ("zh_CN", "-zh")):
            qr = camera.visit("/devices/alice-iphone", lang=lang, before=link)
            setup = "/setup/" + camera.link.rsplit("/", 1)[-1]
            for dark in (False, True):
                desktop = camera.visit("/", lang=lang, dark=dark)
                mobile = camera.visit(setup, lang=lang, dark=dark, mobile=True)
                camera.save("overview%s%s.png" % ("-dark" if dark else "", suffix),
                            '<div class="stage hero%s">%s%s</div>' % (" dark" if dark else "", window(desktop), phone(mobile)), 1.2)
                if lang == "en" and not dark:
                    camera.save("social-preview.png", SOCIAL % (window(desktop) + phone(mobile)), 1)
            camera.save("device%s.png" % suffix, window(qr), 1.25)
            for name, path in (("devices", "/devices"), ("router", "/devices/warehouse"), ("settings", "/settings")):
                camera.save("%s%s.png" % (name, suffix), window(camera.visit(path, lang=lang)), 1.25)
            switches = [camera.visit(path, lang=lang, only=".card:has([name=mode])") for path in ("/", "/devices/bob-thinkpad")]
            camera.save("switch%s.png" % suffix, '<div class="stage cards">%s</div>' % "".join(card(png) for png in switches), 1.6)
            phones = [camera.visit(path, lang=lang, mobile=True) for path in ("/", "/devices", setup)]
            camera.save("phone%s.png" % suffix, '<div class="stage phones">%s</div>' % "".join(phone(png) for png in phones), 1.4)
        browser.close()


if __name__ == "__main__":
    main()
