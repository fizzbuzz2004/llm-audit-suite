#!/usr/bin/env pwsh
<#
.SYNOPSIS
  End-to-end demo for the minimal control-plane vertical slice.

.DESCRIPTION
  Simulates an LLM workflow ("invoice-extraction") in which a prompt carries a
  fake-but-checksum-valid IBAN. The gateway-side redaction is simulated locally
  in this script: the raw prompt never leaves the machine. Only the data-sparse
  audit event is sent to the control plane (POST /events), plus a deliberately
  invalid probe that tries to smuggle the prompt along and is rejected.

  Finally the script fetches the audit report (GET /report) as JSON and HTML,
  stores both under .demo-out/ and checks that the raw IBAN appears nowhere in
  the report.

  Works with Windows PowerShell 5.1 and PowerShell 7+. The script file is
  ASCII-only on purpose.

.EXAMPLE
  docker compose up -d --build
  ./demo.ps1
#>
[CmdletBinding()]
param(
    [string]$BaseUrl = '',
    [string]$OutDir = ''
)

$ErrorActionPreference = 'Stop'

if (-not $BaseUrl) {
    if ($env:CONTROL_PLANE_URL) { $BaseUrl = $env:CONTROL_PLANE_URL } else { $BaseUrl = 'http://localhost:8090' }
}
$BaseUrl = $BaseUrl.TrimEnd('/')
if (-not $OutDir) { $OutDir = Join-Path $PSScriptRoot '.demo-out' }

function Fail([string]$Message) {
    Write-Host ("ERROR: " + $Message) -ForegroundColor Red
    exit 1
}

function Get-Sha256Hex([string]$Text) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
        $hash = $sha.ComputeHash($bytes)
        return (-join ($hash | ForEach-Object { $_.ToString('x2') }))
    } finally {
        $sha.Dispose()
    }
}

function Invoke-Api {
    param(
        [string]$Method,
        [string]$Path,
        $Body = $null,
        [string]$Accept = 'application/json'
    )
    $uri = $BaseUrl + $Path
    try {
        $params = @{
            Method = $Method
            Uri = $uri
            UseBasicParsing = $true
            Headers = @{ Accept = $Accept }
            TimeoutSec = 15
        }
        if ($null -ne $Body) {
            $params['Body'] = [System.Text.Encoding]::UTF8.GetBytes($Body)
            $params['ContentType'] = 'application/json'
        }
        $response = Invoke-WebRequest @params
        return @{ Status = [int]$response.StatusCode; Body = [string]$response.Content }
    } catch {
        # HTTP error status: Windows PowerShell 5.1 (WebException) and
        # PowerShell 7 (HttpResponseException) both expose the response here.
        $errorResponse = $_.Exception.Response
        if ($null -eq $errorResponse) { throw }
        $status = [int]$errorResponse.StatusCode

        # Windows PowerShell keeps the response body in ErrorDetails.
        $text = ''
        if ($_.ErrorDetails -and $_.ErrorDetails.Message) { $text = [string]$_.ErrorDetails.Message }

        if (-not $text) {
            # PowerShell 7: read the HttpResponseMessage content.
            try {
                if ($errorResponse.Content) {
                    $text = [string]$errorResponse.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                }
            } catch { $text = '' }
        }
        if (-not $text) {
            # Fallback: read the (possibly already consumed) response stream.
            try {
                $stream = $errorResponse.GetResponseStream()
                if ($stream) {
                    $reader = New-Object System.IO.StreamReader($stream)
                    try { $text = [string]$reader.ReadToEnd() } finally { $reader.Dispose() }
                }
            } catch { $text = '' }
        }
        return @{ Status = $status; Body = $text }
    }
}

function New-EventJson {
    param(
        [string]$Tenant,
        [string]$Workflow,
        [string]$Provider,
        [string]$Action,
        [string[]]$Entities,
        [string]$Hash,
        [string]$Timestamp,
        [string]$ExtraJson = ''
    )
    $entityJson = '[' + (($Entities | ForEach-Object { '"' + $_ + '"' }) -join ',') + ']'
    return '{"tenant_id":"' + $Tenant + '","workflow_id":"' + $Workflow + '","provider":"' + $Provider + '","policy_action":"' + $Action + '","redacted_entities":' + $entityJson + ',"payload_hash":"' + $Hash + '","timestamp":"' + $Timestamp + '"' + $ExtraJson + '}'
}

function Write-Utf8File([string]$Path, [string]$Content) {
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $utf8)
}

Write-Host "== 1/5  Control plane reachable at $BaseUrl"
$health = $null
try {
    $health = Invoke-Api -Method 'GET' -Path '/healthz'
} catch {
    Fail ("Cannot reach " + $BaseUrl + "/healthz. Start the stack first: docker compose up -d --build  (" + $_.Exception.Message + ")")
}
if ($health.Status -ne 200) {
    Fail ("Health check returned HTTP " + $health.Status + ". Start the stack first: docker compose up -d --build")
}
Write-Host "         GET /healthz -> 200 ok"

Write-Host ''
Write-Host '== 2/5  Simulated gateway-side redaction (happens locally; nothing raw is sent)'
$rawPrompt = 'Please transfer the outstanding invoice to IBAN DE89 3704 0044 0532 0130 00 and confirm by email.'
$iban = 'DE89 3704 0044 0532 0130 00'
$redactedPrompt = $rawPrompt.Replace($iban, '[IBAN_1]')
if ($redactedPrompt.Contains('DE89')) { Fail 'Simulated redaction did not remove the IBAN from the payload.' }
$payloadHash = Get-Sha256Hex $redactedPrompt
$timestamp = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')

Write-Host ("         raw prompt (never sent) : " + $rawPrompt)
Write-Host ("         redacted payload         : " + $redactedPrompt)
Write-Host ('         entity category          : iban')
Write-Host ("         payload_hash             : " + $payloadHash)

$redactedEvent = New-EventJson -Tenant 'acme-corp' -Workflow 'invoice-extraction' -Provider 'openai' `
    -Action 'redacted' -Entities @('iban') -Hash $payloadHash -Timestamp $timestamp

Write-Host ''
Write-Host '== 3/5  Guardrail probe: same event, but with the prompt smuggled in as an extra field'
$probeEvent = New-EventJson -Tenant 'acme-corp' -Workflow 'invoice-extraction' -Provider 'openai' `
    -Action 'redacted' -Entities @('iban') -Hash $payloadHash -Timestamp $timestamp `
    -ExtraJson (',"prompt":"' + $rawPrompt + '"')
$probe = Invoke-Api -Method 'POST' -Path '/events' -Body ('[' + $probeEvent + ']')
if ($probe.Status -ne 422) { Fail ("Expected HTTP 422 for the probe, got " + $probe.Status + ": " + $probe.Body) }
if ($probe.Body.Contains('DE89')) { Fail 'The rejection response echoed the plaintext prompt.' }
$probeJson = $probe.Body | ConvertFrom-Json
Write-Host ("         POST /events -> " + $probe.Status + " " + $probeJson.code + " on field '" + $probeJson.field + "' - plaintext rejected, nothing stored")

Write-Host ''
Write-Host '== 4/5  Send canonical events (no prompt field, categories + hash only)'
$beforeResp = Invoke-Api -Method 'GET' -Path '/report?format=json'
if ($beforeResp.Status -ne 200) { Fail ("GET /report before ingestion returned HTTP " + $beforeResp.Status) }
$eventsBefore = [int](($beforeResp.Body | ConvertFrom-Json).summary.events)

$allowedHash = Get-Sha256Hex 'Summarise the payment terms of this contract.'
$allowedEvent = New-EventJson -Tenant 'globex-eu' -Workflow 'contract-summary' -Provider 'anthropic' `
    -Action 'allowed' -Entities @() -Hash $allowedHash -Timestamp $timestamp
$ingest = Invoke-Api -Method 'POST' -Path '/events' -Body ('[' + $redactedEvent + ',' + $allowedEvent + ']')
if ($ingest.Status -ne 201) { Fail ("Ingestion failed with HTTP " + $ingest.Status + ": " + $ingest.Body) }
$ingestJson = $ingest.Body | ConvertFrom-Json
Write-Host ("         POST /events -> " + $ingest.Status + " accepted=" + $ingestJson.accepted)

Write-Host ''
Write-Host '== 5/5  Audit report'
if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir | Out-Null }
$jsonPath = Join-Path $OutDir 'report.json'
$htmlPath = Join-Path $OutDir 'report.html'

$reportResp = Invoke-Api -Method 'GET' -Path '/report?format=json'
if ($reportResp.Status -ne 200) { Fail ("GET /report?format=json returned HTTP " + $reportResp.Status) }
Write-Utf8File -Path $jsonPath -Content $reportResp.Body
$htmlResp = Invoke-Api -Method 'GET' -Path '/report?format=html' -Accept 'text/html'
if ($htmlResp.Status -ne 200) { Fail ("GET /report?format=html returned HTTP " + $htmlResp.Status) }
Write-Utf8File -Path $htmlPath -Content $htmlResp.Body

if ($reportResp.Body -cmatch 'DE89' -or $htmlResp.Body -cmatch 'DE89') {
    Fail 'Plaintext IBAN prefix "DE89" leaked into the report.'
}

$report = $reportResp.Body | ConvertFrom-Json
$event = @($report.events | Where-Object { $_.workflow_id -eq 'invoice-extraction' })
if ($event.Count -lt 1) { Fail 'The simulated leak is missing from the report.' }
$leak = $event[$event.Count - 1]
$leakEntities = @($leak.redacted_entities) -join ','

if ([int]$report.summary.events -ne ($eventsBefore + 2)) {
    Fail ("Expected exactly 2 new events (the rejected probe must not be stored): before=" + $eventsBefore + " after=" + $report.summary.events)
}
if ($leak.policy_action -ne 'redacted') { Fail ("Expected policy_action=redacted, got " + $leak.policy_action) }
if ($leakEntities -ne 'iban') { Fail ("Expected redacted_entities=[iban], got [" + $leakEntities + "]") }
if ($leak.payload_hash -ne $payloadHash) { Fail 'payload_hash in the report does not match the simulated event.' }
if (@($report.events | Where-Object { $_.policy_action -eq 'allowed' }).Count -lt 1) {
    Fail 'The clean control event is missing from the report.'
}

Write-Host ("         GET /report -> saved " + $jsonPath)
Write-Host ("         GET /report -> saved " + $htmlPath)
Write-Host ("         summary: events=" + $report.summary.events + " redacted_events=" + $report.summary.redacted_events + " redactions_by_entity={iban:" + $report.summary.redactions_by_entity.iban + "}")
Write-Host ''
Write-Host '         How the fake leak appears in the report:'
foreach ($item in @($report.events)) {
    $workflow = [string]$item.workflow_id
    $provider = [string]$item.provider
    $action = [string]$item.policy_action
    $entityList = '[' + (@($item.redacted_entities) -join ',') + ']'
    Write-Host ("           #" + $item.id + "  " + $action + "  tenant=" + $item.tenant_id + "  workflow=" + $workflow + "  provider=" + $provider + "  entities=" + $entityList + "  payload_hash=" + $item.payload_hash)
}
Write-Host ''
Write-Host '         Plaintext IBAN anywhere in the reports: no'
Write-Host ("         Stored events: " + $report.summary.events + "  (exactly 2 added by this run; the rejected probe added nothing)")
Write-Host ''
Write-Host 'Done. The IBAN leak is visible only as policy_action=redacted with entity category "iban" and a payload hash.'
Write-Host ("Open the HTML report: " + $htmlPath)
Write-Host ("Or browse the live HTML view: " + $BaseUrl + "/report?format=html")
