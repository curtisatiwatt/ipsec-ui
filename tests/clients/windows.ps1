# The real Windows with the file from the panel. The server runs in WSL on the same machine.
# Only for machines that are thrown away afterwards, see .github/workflows/clients.yml
$ErrorActionPreference = 'Stop'
$env:WSL_UTF8 = 1
$failed = 0

# "::error::" is how GitHub learns what to show on the page of the run
trap { "::error::line $($_.InvocationInfo.ScriptLineNumber): $_"; exit 1 }
function Check($what, $passed, $seen) {
    if ($passed) { "  ok      $what" } else { "  FAILED  $what`n::error::$what $seen"; $script:failed++ }
}
function Linux($command) { wsl -d Ubuntu-24.04 -u root -- bash -c $command 2>&1 | ForEach-Object { "$_" } }
function Server($arguments) { Linux "docker exec -i ipsec-ui python3 -P - $arguments < /root/ipsec-ui/tests/clients/helper.py" }

'The server'
wsl --update --web-download | Out-Null
wsl --set-default-version 2 | Out-Null
wsl --install -d Ubuntu-24.04 --no-launch --web-download | Out-Null
Start-Process wsl -ArgumentList '-d', 'Ubuntu-24.04', '--', 'sleep', 'infinity' -WindowStyle Hidden     # or WSL stops
Linux 'export DEBIAN_FRONTEND=noninteractive; apt-get update -qq; apt-get install -yqq docker.io docker-compose-v2 >/dev/null 2>&1; cp -r . /root/ipsec-ui'
$address = ((Linux 'hostname -I') -split ' ')[0]
Add-Content C:\Windows\System32\drivers\etc\hosts "`n$address vpn.example.test"
Linux '/root/ipsec-ui/tests/clients/server.sh vpn.example.test'
# The server's way to the internet leads through this PC. With a full tunnel it would go round in circles
$me = ((Linux 'ip route show default') -split ' ')[2]
Linux "iptables -I DOCKER-USER -s 10.86.0.0/24 ! -d $me -j DROP"
Check 'it runs' ((Linux 'docker exec ipsec-ui vpn health') -match 'ok')

"`nThe file from the panel"
$file = "$HOME\Downloads\vpn-pc.cmd"
Linux 'docker exec -i ipsec-ui python3 -P - file pc windows < /root/ipsec-ui/tests/clients/helper.py > /root/vpn-pc.cmd'
Copy-Item (Linux 'wslpath -w /root/vpn-pc.cmd').Trim() $file
Set-Content $file -Stream Zone.Identifier -Value "[ZoneTransfer]`nZoneId=3"         # what browsers do
powershell -Command 'Set-ExecutionPolicy -Scope CurrentUser Restricted -Force' 2>&1 | Out-Null   # as on every new PC
$said = '' | cmd /c $file
Check 'a double-click sets everything up' ("$said" -match 'Done\.')

$name = 'IPsec VPN (vpn.example.test)'
$shell = New-Object -ComObject WScript.Shell
function Connected { (Get-VpnConnection $name).ConnectionStatus -eq 'Connected' }
# The first time, Windows insists on its own dialog
Start-Process rasphone -ArgumentList '-d', "`"$name`""
foreach ($second in 1..30) {
    Start-Sleep 1
    if (Connected) { break }
    if ($shell.AppActivate("Connect $name")) { $shell.SendKeys('{ENTER}') }
}
Check 'the login is filled in, Connect is all it takes' (Connected)

function Reconnect {
    rasdial $name /disconnect | Out-Null
    foreach ($attempt in 1..3) { Start-Sleep 1; rasdial $name | Out-Null; if (Connected) { break } }
    Start-Sleep 3
}
function Reaches($target) { Test-Connection $target -Count 2 -TimeoutSeconds 2 -Quiet }
function Routes {
    # without those of the interface itself
    $all = Get-NetRoute -AddressFamily IPv4 -InterfaceAlias $name -ErrorAction SilentlyContinue
    "$($all.DestinationPrefix | Where-Object { $_ -notmatch '/32$|^224' } | Sort-Object)"
}

"`nWhat goes through the VPN"
Start-Sleep 2
Check 'split tunnel: only the VPN' ((Routes) -eq '10.86.0.0/16') (Routes)
Check 'the server answers, the network behind it does not' ((Reaches '10.86.1.1') -and -not (Reaches '192.168.200.1'))
Server 'set networks=192.168.200.0/24 dns=192.168.200.1'
Reconnect
Check 'a new network needs a new connection, nothing else' ((Routes) -eq '10.86.0.0/16 192.168.200.0/24' -and (Reaches '192.168.200.1')) (Routes)
Check 'the name server in the VPN is asked first' ("$([Net.Dns]::GetHostAddresses('example.com'))" -match '192\.0\.2\.77')
Server 'set mode=full'
Reconnect
Check 'full tunnel: everything' ((Routes) -eq '0.0.0.0/1 10.86.0.0/16 128.0.0.0/1' -and (Reaches '10.86.1.1')) (Routes)
Server 'set mode=split networks= dns='
foreach ($second in 1..15) { Start-Sleep 1; if (-not (Connected)) { break } }
Check 'back to a split tunnel: disconnected, or it would be without internet' (-not (Connected)) (Get-VpnConnection $name).ConnectionStatus
Reconnect
Check 'and only the VPN again' ((Routes) -eq '10.86.0.0/16') (Routes)

if ($failed) {
    "`nThe server's log"
    Linux 'docker logs ipsec-ui 2>&1 | tail -80'
}
exit [int]($failed -gt 0)           # not with what the last program said
