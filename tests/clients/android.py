"""The strongSwan app on a real Android, driven the way a person would.

    tests/clients/server.sh 10.0.2.2                    10.0.2.2 is this machine, seen from an emulator
    python3 tests/clients/android.py strongSwan.apk     with the emulator running

See .github/workflows/clients.yml
"""
import pathlib
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

HERE = pathlib.Path(__file__).resolve().parent
APP, PROFILE = "org.strongswan.android", r"IPsec VPN \(10\.0\.2\.2\)"
failed = 0


def check(what, passed):
    global failed
    print("  %-7s %s" % ("ok" if passed else "FAILED", what), flush=True)
    if not passed:
        failed += 1
        print("::error::" + what)               # GitHub shows it on the page of the run


def run(*argv):
    return subprocess.run(argv, capture_output=True, text=True, timeout=300).stdout.strip()


def adb(command):
    return run("adb", "shell", command)


def helper(*args):
    """What helper.py says, from inside the server's container."""
    with open(HERE / "helper.py") as code:
        return subprocess.run(["docker", "exec", "-i", "ipsec-ui", "python3", "-P", "-", *args],
                              stdin=code, capture_output=True, text=True, check=True).stdout


def screen():
    """Everything on it: a list of {"text", "content-desc", "bounds", ...}"""
    adb("uiautomator dump /sdcard/screen.xml")
    try:
        return [node.attrib for node in ET.fromstring(adb("cat /sdcard/screen.xml")).iter("node")]
    except ET.ParseError:           # it was just changing
        return []


def find(pattern):
    """The first thing on the screen with such a text."""
    return next((node for node in screen() for key in ("text", "content-desc")
                 if re.fullmatch(pattern, node.get(key, ""), re.I)), None)


def tap(pattern, seconds=15):
    """Tap on something as soon as it is there -> whether it ever was."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        # emulators are slow, and Android complains about its own programs
        nuisance = find(".*isn't responding") and find("Wait")
        node = nuisance or find(pattern)
        if node:
            left, top, right, bottom = map(int, re.findall(r"\d+", node["bounds"]))
            adb("input tap %d %d" % ((left + right) // 2, (top + bottom) // 2))
            time.sleep(1)
            if not nuisance:
                return True
        time.sleep(0.5)
    return False


def open_app():
    adb("monkey -p %s -c android.intent.category.LAUNCHER 1" % APP)
    time.sleep(2)


def reconnect():
    open_app()
    tap("Disconnect")
    time.sleep(2)
    tap(PROFILE)
    time.sleep(5)


def routes():
    found = re.findall(r"^(\S+) dev tun\d+ table \d+ ", adb("ip route show table all"), re.M)
    return sorted({net for net in found if "/" in net and ":" not in net or net == "default"})


def reaches(address):
    return " 0% packet loss" in adb("ping -c2 -W3 " + address)


def main(package):
    print("Setting it up")
    adb("settings put global hide_error_dialogs 1")
    run("adb", "install", "-r", package)
    for scale in ("window_animation_scale", "transition_animation_scale", "animator_duration_scale"):
        adb("settings put global %s 0" % scale)
    pathlib.Path("vpn.sswan").write_text(helper("file", "pc", "android"))
    run("adb", "push", "vpn.sswan", "/sdcard/Download/vpn.sswan")
    open_app()
    check("the app imports the profile", tap("More options") and tap("Import VPN profile")
          and (tap("vpn.sswan", 5) or tap("Show roots") and tap("Downloads") and tap("vpn.sswan")) and tap("Import"))
    tap(PROFILE)
    questions = 0
    while questions < 6 and tap("OK|Allow", 6):
        questions += 1
    check("it connects, after %d questions" % questions, find("Connected"))

    print("\nWhat goes through the VPN")
    check("split tunnel: only the VPN", routes() == ["10.86.0.0/16"])
    check("the server answers, the network behind it does not", reaches("10.86.1.1") and not reaches("192.168.200.1"))
    helper("set", "networks=192.168.200.0/24")
    reconnect()
    check("a new network needs a new connection, nothing else",
          routes() == ["10.86.0.0/16", "192.168.200.0/24"] and reaches("192.168.200.1"))
    helper("set", "mode=full")
    reconnect()
    check("full tunnel: everything", routes() == ["default"] and reaches("10.86.1.1"))
    helper("set", "mode=split", "networks=")
    deadline = time.monotonic() + 40
    while routes() != ["10.86.0.0/16"] and time.monotonic() < deadline:
        time.sleep(1)
    check("back to a split tunnel: nobody has to touch the phone", routes() == ["10.86.0.0/16"] and reaches("10.86.1.1"))

    if failed:
        print("\nOn the screen:", [node["text"] for node in screen() if node.get("text")])
        print("\nThe server's log\n" + run("docker", "exec", "ipsec-ui", "vpn", "logs", "-n", "80"))
    return bool(failed)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
