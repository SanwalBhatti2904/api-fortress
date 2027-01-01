<#
 API Fortress end-to-end smoke test (PowerShell) with hard assertions; exits non-zero on failure.
   pwsh scripts/smoke.ps1 [-BinDir <dir>] [-Port 8421]
 Starts its own mock API (127.0.0.1:9319), a logging "safety probe" server (127.0.0.1:9555) and the app,
 on a throw-away data directory. Works on PowerShell 7+ (Windows/Linux/macOS) and Windows PowerShell 5.1 syntax.
#>
param([string]$BinDir = "", [int]$Port = 8421)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$isWin = ($env:OS -eq "Windows_NT")
$ext = if ($isWin) { ".exe" } else { "" }
if (-not $BinDir) { $BinDir = Join-Path $Root ($(if ($isWin) { "build\windows-amd64" } else { "build/linux-amd64" })) }
if (-not (Test-Path (Join-Path $BinDir "apifortress$ext"))) { $BinDir = Join-Path $Root "build" }
$App = Join-Path $BinDir "apifortress$ext"; $Mock = Join-Path $BinDir "mockapi$ext"
if (-not ((Test-Path $App) -and (Test-Path $Mock))) { Write-Host "binaries not found in $BinDir"; exit 2 }
$Analyzer = Join-Path $BinDir "apifortress-analyzer$ext"
$B = "http://127.0.0.1:$Port"
$Work = Join-Path ([IO.Path]::GetTempPath()) ("afsmoke-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Path $Work | Out-Null
$script:Pass = 0; $script:Fail = 0; $procs = @(); $listener = $null
$hide = @{}; if ($isWin) { $hide.WindowStyle = "Hidden" }   # -WindowStyle exists on Windows only

function Ok($m)  { $script:Pass++; Write-Host "  PASS  $m" }
function Bad($m, $why = "") { $script:Fail++; Write-Host "  FAIL  $m $(if ($why) { '- ' + $why })" }
function ExpectEq($name, $got, $want) { if ("$got" -eq "$want") { Ok "$name ($got)" } else { Bad $name "got '$got', want '$want'" } }
function ExpectTrue($name, $cond, $why = "") { if ($cond) { Ok $name } else { Bad $name $why } }

# Req: returns @{Code; Json; Raw; Headers}; never throws on HTTP errors (works on PS 5.1 and 7+)
function Req($method, $path, $body = $null, $headers = @{}) {
  $p = @{ Uri = "$B$path"; Method = $method; UseBasicParsing = $true; Headers = $headers; ErrorAction = "Stop" }
  if ($null -ne $body) { $p.Body = $(if ($body -is [string]) { $body } else { $body | ConvertTo-Json -Depth 12 -Compress }); $p.ContentType = "application/json" }
  try { $r = Invoke-WebRequest @p; $code = [int]$r.StatusCode; $raw = $r.Content; $hdr = $r.Headers }
  catch {
    $resp = $_.Exception.Response; $code = if ($resp) { [int]$resp.StatusCode } else { 0 }; $hdr = @{}
    $raw = if ($_.ErrorDetails -and $_.ErrorDetails.Message) { $_.ErrorDetails.Message } elseif ($resp -and $resp.GetResponseStream) { (New-Object IO.StreamReader($resp.GetResponseStream())).ReadToEnd() } else { "" }
  }
  $json = $null; try { if ($raw) { $json = $raw | ConvertFrom-Json } } catch {}
  return @{ Code = $code; Json = $json; Raw = $raw; Headers = $hdr }
}
function WaitRun($aid, $secs = 60) { for ($i = 0; $i -lt $secs * 2; $i++) { $r = Req GET "/api/assessments/$aid"; if ($r.Json.status -ne "running") { return $r.Json }; Start-Sleep -Milliseconds 500 }; return $r.Json }

try {
  Write-Host "== starting stack"
  $procs += Start-Process -FilePath $Mock -PassThru -RedirectStandardOutput "$Work/mock.out" -RedirectStandardError "$Work/mock.err" @hide
  Set-Content -Path "$Work/sys.off.json" -Value '{"local_test_mode": false}'
  $args = @("-open=false", "-addr", "127.0.0.1:$Port", "-data", "$Work/data", "-web", (Join-Path $Root "web"), "-sysconfig", "$Work/sys.off.json")
  if (Test-Path $Analyzer) { $args += @("-analyzer", $Analyzer) }
  $procs += Start-Process -FilePath $App -ArgumentList $args -PassThru -RedirectStandardOutput "$Work/app.out" -RedirectStandardError "$Work/app.err" @hide
  # safety-probe target: records every request it receives
  $probeHits = [System.Collections.Concurrent.ConcurrentBag[string]]::new()
  $listener = New-Object System.Net.HttpListener; $listener.Prefixes.Add("http://127.0.0.1:9555/"); $listener.Start()
  $ps = [powershell]::Create(); $null = $ps.AddScript({ param($l, $bag)
      while ($l.IsListening) { try { $c = $l.GetContext(); $bag.Add($c.Request.HttpMethod + " " + $c.Request.RawUrl); $b = [Text.Encoding]::UTF8.GetBytes('{"ok":true}'); $c.Response.ContentType = "application/json"; $c.Response.OutputStream.Write($b, 0, $b.Length); $c.Response.Close() } catch { break } } }).AddArgument($listener).AddArgument($probeHits)
  $null = $ps.BeginInvoke()
  for ($i = 0; $i -lt 60; $i++) { if ((Req GET "/api/health").Code -eq 200) { break }; Start-Sleep -Milliseconds 250 }

  Write-Host "== health, meta, headers"
  $r = Req GET "/api/health"; ExpectEq "GET /api/health" $r.Code 200; ExpectEq "version" $r.Json.version "1.2.0"
  ExpectTrue "CSP header present" ("$($r.Headers['Content-Security-Policy'])" -match "script-src 'self'")

  Write-Host "== settings (partial update must not clobber TLS verification)"
  $r = Req PUT "/api/settings" '{"allow_private_networks":true}'; ExpectEq "PUT /api/settings" $r.Code 200
  ExpectEq "verify_tls stays true" $r.Json.verify_tls $true; ExpectEq "private networks enabled" $r.Json.allow_private_networks $true

  Write-Host "== project, target, import"
  $r = Req POST "/api/projects" '{"name":"SmokePS","environment":"development"}'; ExpectEq "create project" $r.Code 201; $pid1 = $r.Json.id
  $r = Req POST "/api/projects/$pid1/targets" '{"host":"127.0.0.1:9319"}'; ExpectEq "authorize mock target" $r.Code 201
  $spec = Get-Content -Raw (Join-Path $Root "samples/mock-retail-openapi.json")
  $r = Req POST "/api/projects/$pid1/endpoints/import" (@{ spec = $spec } | ConvertTo-Json -Compress); ExpectEq "import sample spec" $r.Code 201; ExpectEq "endpoints imported" $r.Json.imported 11
  $r = Req GET "/api/projects/$pid1/endpoints?limit=5&offset=5"; ExpectEq "page size" @($r.Json.endpoints).Count 5; ExpectEq "page total" $r.Json.total 11

  Write-Host "== boundaries"
  $r = Req POST "/api/projects/$pid1/endpoints" '{"host":"169.254.169.254","method":"GET","path":"/latest/meta-data"}'; ExpectEq "cloud metadata host rejected" $r.Code 403
  $r = Req POST "/api/projects/$pid1/assessments" '{"mode":"active"}'; ExpectEq "active without confirm" $r.Code 403
  $r = Req POST "/api/projects" '{"name":"csrf","environment":"development"}' @{ Origin = "http://evil.example" }; ExpectEq "cross-origin write blocked" $r.Code 403
  $r = Req DELETE "/api/projects/99999/targets/1"; ExpectEq "unknown project -> 404" $r.Code 404

  Write-Host "== credentials + active assessment"
  $r = Req POST "/api/vault/passphrase" '{"passphrase":"smoke-test-passphrase"}'; ExpectEq "unlock vault" $r.Code 200
  $bearer = [regex]::Match((Get-Content -Raw (Join-Path $Root "cmd/mockapi/main.go")), 'const validBearer = "([^"]+)"').Groups[1].Value
  $r = Req POST "/api/projects/$pid1/secrets" (@{ name = "Bearer token"; kind = "bearer"; value = $bearer } | ConvertTo-Json -Compress); ExpectEq "store bearer credential" $r.Code 201
  ExpectTrue "hint is masked" ($r.Json.hint -like "*``**" -and $r.Raw -notlike "*$bearer*")
  $r = Req POST "/api/projects/$pid1/assessments" '{"mode":"active","confirm":true}'; ExpectEq "start active (202 Accepted)" $r.Code 202
  $a = WaitRun $r.Json.id; ExpectEq "active completed" $a.status "completed"; ExpectEq "progress 100" ([int]$a.progress) 100
  ExpectTrue "requests were sent" ($a.requests -gt 10) "requests=$($a.requests)"
  $aid = $a.id
  $f = (Req GET "/api/assessments/$aid/findings").Json; $ids = @($f | ForEach-Object { $_.check_id }) | Sort-Object -Unique
  $missing = @("HTTPS-001", "HDR-001", "RATE-001", "DISC-001", "METHOD-001", "SCOPE-002") | Where-Object { $ids -notcontains $_ }
  ExpectTrue "expected finding categories present" (@($missing).Count -eq 0) ("missing: " + ($missing -join ","))
  ExpectEq "mutating operations skipped (POST, DELETE)" @($f | Where-Object { $_.check_id -eq "SCOPE-002" }).Count 2
  ExpectTrue "no bearer token inside findings" (($f | ConvertTo-Json -Depth 6) -notlike "*$bearer*")
  if (Test-Path $Analyzer) { ExpectTrue "Rust analyzer evidence merged into findings" (@($f | Where-Object { $_.evidence -like "*[Rust analyzer]*" }).Count -gt 0) }
  $st = (Req GET "/api/stats").Json.http_status_dist
  ExpectTrue "HTTP status distribution has 2xx and 4xx" (($st.'2xx' -gt 0) -and ($st.'4xx' -gt 0))

  Write-Host "== reports + CSV"
  $htmlRep = Req GET "/api/assessments/$aid/report/html"; ExpectTrue "HTML has section markers" ($htmlRep.Raw -match "<h2>Findings" -and $htmlRep.Raw -match "<h2>Target Scope") ; ExpectTrue "HTML report contains no token" ($htmlRep.Raw -notlike "*$bearer*")
  Invoke-WebRequest -UseBasicParsing -Uri "$B/api/assessments/$aid/report/pdf" -OutFile "$Work/r.pdf"
  $pdf = [IO.File]::ReadAllBytes("$Work/r.pdf"); $head = [Text.Encoding]::ASCII.GetString($pdf, 0, 5); $tail = [Text.Encoding]::ASCII.GetString($pdf, [Math]::Max(0, $pdf.Length - 32), [Math]::Min(32, $pdf.Length))
  ExpectTrue "PDF is valid (%PDF- ... %%EOF, $($pdf.Length) bytes)" ($head -eq "%PDF-" -and $tail -match "%%EOF" -and $pdf.Length -gt 2000)
  $jr = Req GET "/api/assessments/$aid/report/json"; ExpectTrue "JSON report parses" ($null -ne $jr.Json)
  $csv = Req GET "/api/findings/export.csv?assessment_id=$aid"; $rows = @($csv.Raw -split "`n" | Where-Object { $_ })
  ExpectTrue "CSV export has header + one row per finding" ($rows[0] -like "id,assessment_id,project_id,check_id,severity*" -and $rows.Count -ge @($f).Count + 1)

  Write-Host "== safety probe: mutating methods must never reach a target"
  $r = Req POST "/api/projects" '{"name":"SafetyProbe","environment":"development"}'; $pid2 = $r.Json.id
  $null = Req POST "/api/projects/$pid2/targets" '{"host":"127.0.0.1:9555"}'
  $paths = @{ "/items/{id}" = [ordered]@{} }; foreach ($m in "get", "post", "put", "delete", "patch") { $paths["/items/{id}"][$m] = @{ responses = @{ "200" = @{ description = "ok" } } } }
  $spec2 = @{ openapi = "3.0.0"; info = @{ title = "m"; version = "1" }; servers = @(@{ url = "http://127.0.0.1:9555" }); paths = $paths } | ConvertTo-Json -Depth 12 -Compress
  $r = Req POST "/api/projects/$pid2/endpoints/import" (@{ spec = $spec2 } | ConvertTo-Json -Compress); ExpectEq "import 5-method spec" $r.Json.imported 5
  $r = Req POST "/api/projects/$pid2/assessments" '{"mode":"active","confirm":true}'; $a2 = WaitRun $r.Json.id
  ExpectEq "safety-probe assessment completed" $a2.status "completed"
  $hits = @($probeHits.ToArray()); $bad = @($hits | Where-Object { $_ -match "^(POST|PUT|PATCH|DELETE|TRACE|CONNECT) " })
  ExpectEq "mutating requests received by target" $bad.Count 0
  ExpectTrue "safe requests did reach the target ($($hits.Count))" ($hits.Count -gt 0)
  ExpectTrue "path templates substituted (/items/1)" (-not ($hits -match "%7B"))

  Write-Host "== project scoping"
  $tid = (Req GET "/api/projects/$pid1/targets").Json[0].id
  $r = Req DELETE "/api/projects/$pid2/targets/$tid"; ExpectEq "delete other project's target -> 404" $r.Code 404
}
finally {
  if ($listener) { try { $listener.Stop() } catch {} }
  foreach ($p in $procs) { try { if ($p -and -not $p.HasExited) { $p.Kill() } } catch {} }
  Start-Sleep -Milliseconds 300; Remove-Item -Recurse -Force $Work -ErrorAction SilentlyContinue
}
Write-Host ""; Write-Host "RESULT: $script:Pass passed, $script:Fail failed"
if ($script:Fail -gt 0) { exit 1 } else { exit 0 }
