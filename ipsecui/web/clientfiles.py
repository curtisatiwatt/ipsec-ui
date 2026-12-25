"""Configuration files for the devices. Everything here is plain data in, bytes out."""
import base64
import hashlib
import json
import plistlib
import re
import uuid

_NAMESPACE = uuid.UUID("5b0f7a52-6d6c-4d0e-9c0e-6970736563ff")


def _uuid(*parts):
    """The same device always gets the same id, so installing a new version replaces the old one."""
    return str(uuid.uuid5(_NAMESPACE, "/".join(parts)))


def ca_der(ca_pem):
    return base64.b64decode("".join(l for l in ca_pem.splitlines() if l and not l.startswith("-----")))


def title(info):
    """What the connection is called on the device. The address keeps two servers apart."""
    return "%s (%s)" % (info["vpn_name"], info["host"])


def apple_profile(device, info, ca_pem):
    """.mobileconfig for iPhone, iPad and Mac: CA certificate and IKEv2 connection in one. It says
    nothing about what goes through the VPN: Apple devices do what the server offers."""
    host, name = info["host"], device["name"]
    # P-256 and AES-256-GCM: on the server's list, and quick on phones
    algorithms = {"EncryptionAlgorithm": "AES-256-GCM", "IntegrityAlgorithm": "SHA2-256",
                  "DiffieHellmanGroup": 19, "LifeTimeInMinutes": 1440}
    ca_id = _uuid(info["ca_name"], name, "ca").upper()
    vpn_id = _uuid(info["ca_name"], name, "vpn").upper()
    vpn = {
        "PayloadType": "com.apple.vpn.managed", "PayloadVersion": 1,
        "PayloadIdentifier": "ipsec-ui.vpn." + vpn_id, "PayloadUUID": vpn_id,
        "PayloadDisplayName": title(info), "UserDefinedName": title(info),
        "VPNType": "IKEv2",
        "IKEv2": {
            "RemoteAddress": host, "RemoteIdentifier": host, "LocalIdentifier": name,
            "AuthenticationMethod": "None", "ExtendedAuthEnabled": 1,
            "AuthName": name, "AuthPassword": device["password"],
            # makes the device ask for the certificate, and check who signed it
            "ServerCertificateIssuerCommonName": info["ca_name"], "ServerCertificateCommonName": host,
            "EnableCertificateRevocationCheck": 0, "DeadPeerDetectionRate": "Medium",
            "DisableMOBIKE": 0, "DisableRedirect": 1, "EnablePFS": 1, "OnDemandEnabled": 0,
            "IKESecurityAssociationParameters": algorithms, "ChildSecurityAssociationParameters": algorithms,
        },
    }
    profile_id = _uuid(info["ca_name"], name, "profile").upper()
    return plistlib.dumps({
        "PayloadType": "Configuration", "PayloadVersion": 1,
        "PayloadIdentifier": "ipsec-ui.profile." + profile_id, "PayloadUUID": profile_id,
        "PayloadDisplayName": "%s - %s" % (info["vpn_name"], name),
        "PayloadRemovalDisallowed": False,
        "PayloadContent": [
            {"PayloadType": "com.apple.security.root", "PayloadVersion": 1,
             "PayloadIdentifier": "ipsec-ui.ca." + ca_id, "PayloadUUID": ca_id,
             "PayloadDisplayName": info["ca_name"], "PayloadCertificateFileName": "ca.cer",
             "PayloadContent": ca_der(ca_pem)},
            vpn,
        ],
    })


def android_profile(device, info, ca_pem):
    """.sswan for the strongSwan app.
    https://docs.strongswan.org/docs/latest/os/androidVpnClientProfiles.html"""
    profile = {
        "uuid": _uuid(info["ca_name"], device["name"], "vpn"),
        "name": title(info),
        "type": "ikev2-eap",
        "remote": {"addr": info["host"], "cert": base64.b64encode(ca_der(ca_pem)).decode()},
        "local": {"eap_id": device["name"], "shared_secret": device["password"]},
    }
    if info["mode"] == "full":          # the VPN has no IPv6: better none than past the VPN
        profile["split-tunneling"] = {"block-ipv6": True}
    return json.dumps(profile, indent=2, ensure_ascii=False).encode()


_WINDOWS = r"""<# :: Sets up the VPN on Windows 10 and 11: double-click this file.
@echo off
rem  It holds the password: do not pass it on.
rem  These lines are for cmd.exe, which hands the rest to PowerShell. A PowerShell file would be
rem  refused on most computers, because Windows does not run those unless told to.
set "SETUP=%~f0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Invoke-Expression ([IO.File]::ReadAllText($env:SETUP))"
exit /b
#>
$ErrorActionPreference = 'Stop'
$name     = '__NAME__'
$server   = '__SERVER__'
$user     = '__DEVICE__'
$password = '__PASSWORD__'

function Stop-Here($text, $colour) {
    Write-Host "`n$text`n" -ForegroundColor $colour
    if ($Host.Name -eq 'ConsoleHost' -and -not [Console]::IsInputRedirected) { Read-Host 'Press Enter to close' | Out-Null }
}

function Test-Trusted {     # not with Test-Path: the drive Cert: is behind at times
    $roots = New-Object Security.Cryptography.X509Certificates.X509Store 'Root', 'LocalMachine'
    $roots.Open('ReadOnly')
    $roots.Certificates.Find('FindByThumbprint', '__CA_PRINT__', $false).Count -gt 0
    $roots.Close()
}

try {
    # 1) Trust the VPN's own certificate authority. Only this step is for the administrator.
    if (-not (Test-Trusted)) {
        $file = Join-Path $env:TEMP 'ipsec-ui-ca.cer'
        [IO.File]::WriteAllBytes($file, [Convert]::FromBase64String('__CA__'))
        $me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
        $ask = @{}
        if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { $ask.Verb = 'RunAs' }
        Write-Host 'Windows asks for permission to add the certificate of the VPN server ...'
        try {
            Start-Process certutil.exe @ask -Wait -WindowStyle Hidden -ArgumentList '-f', '-addstore', 'Root', "`"$file`""
        } catch {}              # somebody said no
        Remove-Item $file
        if (-not (Test-Trusted)) { throw 'The certificate was not added. Run this file again and say yes.' }
    }

    # 2) Create the connection, replacing an older one of the same name
    $old = Get-VpnConnection -Name $name -ErrorAction SilentlyContinue
    if ($old) {
        if ($old.ConnectionStatus -ne 'Disconnected') { rasdial.exe $name /disconnect | Out-Null }
        Remove-VpnConnection -Name $name -Force
    }
    Add-VpnConnection -Name $name -ServerAddress $server -TunnelType IKEv2 -AuthenticationMethod EAP `
        -EncryptionLevel Required -RememberCredential -SplitTunneling -Force
    Add-VpnConnectionRoute -ConnectionName $name -DestinationPrefix '__NETWORK__'

    # 3) Strong encryption instead of Windows' defaults (3DES, SHA-1, 1024-bit keys)
    Set-VpnConnectionIPsecConfiguration -ConnectionName $name `
        -AuthenticationTransformConstants GCMAES256 -CipherTransformConstants GCMAES256 `
        -EncryptionMethod AES256 -IntegrityCheckMethod SHA256 -DHGroup Group14 -PfsGroup None -Force

    # 4) What else goes through the VPN is up to the server. It tells Windows with every connection.
    #    Left alone, Windows would add all of 10.0.0.0/8, and prefer the name servers outside the VPN.
    $wanted    = @{ DisableClassBasedDefaultRoute = 1; IpInterfaceMetric = 1 }
    $phonebook = Join-Path $env:AppData 'Microsoft\Network\Connections\Pbk\rasphone.pbk'
    $latin1    = [Text.Encoding]::GetEncoding(28591)        # keeps every byte as it is
    $section   = ''
    $lines = foreach ($line in [IO.File]::ReadAllLines($phonebook, $latin1)) {
        if ($line -match '^\[(.+)\]$') { $section = $Matches[1] }
        $key = $line.Split('=')[0]
        if ($section -eq $name -and $wanted.ContainsKey($key)) { "$key=$($wanted[$key])" } else { $line }
    }
    [IO.File]::WriteAllLines($phonebook, [string[]]$lines, $latin1)

    # 5) Save the user name and the password, as the check box in the dialog does
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class VpnLogin {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct RasCredentials {
        public int Size; public uint Mask;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 257)] public string User;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 257)] public string Password;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 16)] public string Domain;
    }
    [DllImport("rasapi32.dll", CharSet = CharSet.Unicode)]
    static extern uint RasSetCredentialsW(string phonebook, string entry, ref RasCredentials credentials, bool clear);
    public static uint Save(string entry, string user, string password) {
        var c = new RasCredentials { Mask = 3, User = user, Password = password, Domain = "" };
        c.Size = Marshal.SizeOf(typeof(RasCredentials));
        return RasSetCredentialsW(null, entry, ref c, false);
    }
}
'@
    $saved = [VpnLogin]::Save($name, $user, $password) -eq 0
    $hint = if ($saved) { '' } else { "`nUser name: $user   Password: $password" }
    Stop-Here "Done. Click the network icon next to the clock, then VPN > $name > Connect.$hint" Green
} catch {
    Stop-Here "That did not work: $($_.Exception.Message)" Red
    exit 1
}
"""


def windows_filename(device):
    return "vpn-%s.cmd" % device["name"].replace("@", "-at-")


def windows_script(device, info, ca_pem):
    ca = ca_der(ca_pem)
    values = {"NAME": title(info), "SERVER": info["host"], "DEVICE": device["name"], "PASSWORD": device["password"],
              "NETWORK": info["nets"]["vpn"], "CA": base64.b64encode(ca).decode(),
              "CA_PRINT": hashlib.sha1(ca).hexdigest().upper()}                       # noqa: S324 (how Windows names it)
    # all at once: a name or a password may look like one of these, too
    text = re.sub("__(%s)__" % "|".join(values), lambda found: values[found[1]], _WINDOWS)
    return text.replace("\n", "\r\n").encode("ascii")


_SCRIPT = """\
#!/bin/sh
# %(purpose)s
#
# Needs strongSwan with its swanctl command. Install it with one of these:
#
#   Debian, Ubuntu:
#     apt install charon-systemd strongswan-swanctl libcharon-extra-plugins libcharon-extauth-plugins
#   Fedora:
#     dnf install strongswan
#   OpenWrt 24.10 (25.12 and later: "apk add" instead of "opkg install"):
#     opkg update && opkg install strongswan-default strongswan-swanctl strongswan-mod-openssl \\
#       strongswan-mod-kdf strongswan-mod-gcm strongswan-mod-md4 strongswan-mod-eap-identity strongswan-mod-eap-mschapv2
#
# Then run this as root:  sh %(file)s
# To undo it, delete /etc/swanctl/conf.d/%(conf)s.conf and run: swanctl --load-all
set -e
command -v swanctl >/dev/null || { echo "swanctl is missing, see the top of this script" >&2; exit 1; }
dir=/etc/swanctl
[ -d /etc/strongswan/swanctl ] && dir=/etc/strongswan/swanctl      # Fedora
umask 077
mkdir -p "$dir/conf.d" "$dir/x509ca"
%(files)s
# strongSwan's own service loads everything in conf.d, now and at every boot
if [ -d /run/systemd/system ]; then
    systemctl enable --now strongswan
elif [ -x /etc/init.d/swanctl ]; then       # OpenWrt
    /etc/init.d/swanctl enable
    /etc/init.d/swanctl start
fi
for second in 1 2 3 4 5 6 7 8 9 10; do
    swanctl --stats >/dev/null 2>&1 && break
    sleep 1
done
swanctl --load-all --noprompt
echo "Done. See the connection with: swanctl --list-sas"
"""

_CLIENT_CONF = """\
connections {
  %(conf)s {
    version = 2
    remote_addrs = %(host)s
    vips = 0.0.0.0
    keyingtries = 0
    dpd_delay = 30s
    proposals = aes256gcm16-prfsha384-ecp256, aes256-sha256-modp2048
    local {
      auth = eap-mschapv2
      id = "%(name)s"
      eap_id = "%(name)s"
    }
    remote {
      auth = pubkey
      id = "%(host)s"
    }
    children {
      %(conf)s {
        # ask for everything, the server answers with the networks that go through the VPN
        remote_ts = 0.0.0.0/0
        esp_proposals = aes256gcm16, aes256-sha256
        start_action = start
        close_action = start
        dpd_action = restart
      }
    }
  }
}
secrets {
  eap-%(conf)s {
    id = "%(name)s"
    secret = "%(password)s"
  }
}
"""

_SITE_CONF = """\
connections {
  %(conf)s {
    version = 2
    remote_addrs = %(host)s
    keyingtries = 0
    dpd_delay = 30s
    proposals = aes256gcm16-prfsha384-ecp256, aes256-sha256-modp2048
    local {
      auth = psk
      id = "%(name)s"
    }
    remote {
      auth = psk
      id = "%(server_id)s"
    }
    children {
      %(conf)s {
        local_ts = %(lan)s
        remote_ts = %(reach)s
        esp_proposals = aes256gcm16, aes256-sha256
        start_action = start
        close_action = start
        dpd_action = restart
      }
    }
  }
}
secrets {
  ike-%(conf)s {
    id-local = "%(name)s"
    id-remote = "%(server_id)s"
    secret = "%(key)s"
  }
}
"""


def script_filename(device):
    return "vpn-%s.sh" % device["name"].replace("@", "-at-")


def _write_file(path, text):
    return "cat > \"$dir/%s\" <<'END'\n%s\nEND" % (path, text.strip())


def client_script(device, info, ca_pem):
    """A Linux machine or OpenWrt router as a client with one VPN address."""
    values = {"conf": "ipsec-ui", "file": script_filename(device), "name": device["name"],
              "password": device["password"], "host": info["host"],
              "purpose": "Connects this machine to %s as %s." % (title(info), device["name"])}
    return (_SCRIPT % dict(values, files="\n".join([
        _write_file("x509ca/ipsec-ui-ca.crt", ca_pem),
        _write_file("conf.d/ipsec-ui.conf", _CLIENT_CONF % values)]))).encode()


def site_script(device, info):
    """A Linux or OpenWrt router that connects the LAN behind it."""
    values = {"conf": "ipsec-ui-site", "file": script_filename(device), "name": device["name"],
              "host": info["host"], "server_id": info["site_server_id"], "key": device["key"],
              "lan": ", ".join(device["lan"]), "reach": ", ".join(device["reach"]),
              "purpose": "Connects %s to %s as %s." % (", ".join(device["lan"]), title(info), device["name"])}
    return (_SCRIPT % dict(values, files=_write_file("conf.d/ipsec-ui-site.conf", _SITE_CONF % values))).encode()
