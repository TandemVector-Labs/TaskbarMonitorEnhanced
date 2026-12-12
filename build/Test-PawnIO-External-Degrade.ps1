# R85 hermetic negative runtime test: a missing proprietary PawnIO binary cannot install
# driver/services or mutate the real host. An isolated copy only mocks the read-only
# PawnIO version discovery function so installed PawnIO on the developer PC is untouched.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$Root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$Helper=Join-Path $Root 'installer\TBME_Setup_Elevated_Helper.ps1'
$Base=Join-Path $Root 'artifacts\_r85_external_degrade_test'
$Payload=Join-Path $Base 'payload'
$App=Join-Path $Base 'local_app'
$Mock=Join-Path $Base 'helper_mocked_pawnio_discovery.ps1'
$Result=Join-Path $App 'Logs\sensor_install_result.json'
$Log=Join-Path $App 'Logs\sensor_install.log'
if(Test-Path -LiteralPath $Base){throw 'R85 UNSAFE FIXTURE REUSE'}
if(!(Test-Path -LiteralPath $Helper -PathType Leaf)){throw 'R85 HELPER MISSING'}
$source=Get-Content -LiteralPath $Helper -Raw
$guardAt=$source.IndexOf('PAWNIO_UPSTREAM_EXTERNAL_INSTALL_REQUIRED',[StringComparison]::Ordinal)
$captureAt=$source.IndexOf('if(-not(Capture-PreviousSensorLayer))',[StringComparison]::Ordinal)
if($guardAt -lt 0 -or $captureAt -le $guardAt){throw 'R85 EARLY DEGRADED GUARD NOT BEFORE SENSOR MUTATION'}
$tok=$null;$errs=$null
$ast=[Management.Automation.Language.Parser]::ParseInput($source,[ref]$tok,[ref]$errs)
if($errs.Count -ne 0){throw 'R85 HELPER HAS PARSER ERRORS'}
$funcs=@($ast.FindAll({param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -ceq 'Get-PawnIOVersion'},$true))
if($funcs.Count -ne 1){throw 'R85 EXACT FUNCTION REPLACEMENT AMBIGUOUS'}
$preflightFns=@($ast.FindAll({param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -ceq 'Assert-SensorPrivilegedBoundary'},$true))
if($preflightFns.Count -ne 1){throw 'R85 PRIVILEGED PREFLIGHT SOURCE MISSING OR AMBIGUOUS'}
$preCall='$validatedSensorSid=Assert-SensorPrivilegedBoundary $Mode $PayloadDir $AppRoot $UserId'
$writeMark='New-Item -ItemType Directory -Force -Path $LogsRoot'
$preAt=$source.IndexOf($preCall,[StringComparison]::Ordinal)
$writeAt=$source.IndexOf($writeMark,[StringComparison]::Ordinal)
if($preAt -lt 0 -or $writeAt -lt 0 -or $preAt -ge $writeAt){
    throw 'R85 PRIVILEGED PREFLIGHT NOT BEFORE LIVE LOG/RESULT MUTATION'
}
$node=$funcs[0]
$preNode=$preflightFns[0]
if($preNode.Extent.EndOffset -ge $node.Extent.StartOffset){
    throw 'R85 PREFLIGHT MOCK OFFSET ORDER INVALID'
}
# FIRST replace later PawnIO discovery AST node, then earlier boundary AST node
# with a fixture-only mock. The live helper is never rewritten or executed.
$mocked=$source.Substring(0,$node.Extent.StartOffset)+"function Get-PawnIOVersion { return '' }"+$source.Substring($node.Extent.EndOffset)
$fixtureBoundary=@'
function Assert-SensorPrivilegedBoundary(
  [string]$RequestedMode,[string]$RequestedPayload,[string]$RequestedAppRoot,[string]$RequestedUser
){
  # This file exists ONLY inside the R85 transient fixture, not the Setup PE.
  # It cannot admit any live user, UAC account or location.
  if($RequestedMode -cne 'Install' -or
     $RequestedUser -cne 'R85_TEST_FIXTURE_NO_DRIVER'){
    throw 'R85_MOCK_USER_OR_MODE_REFUSED'
  }
  $fixture=[IO.Path]::GetFullPath((Split-Path -Parent $PSCommandPath))
  if([IO.Path]::GetFileName($fixture) -cne '_r85_external_degrade_test'){
    throw 'R85_MOCK_NOT_IN_DEDICATED_FIXTURE'
  }
  $expectedPayload=[IO.Path]::GetFullPath((Join-Path $fixture 'payload'))
  $expectedApp=[IO.Path]::GetFullPath((Join-Path $fixture 'local_app'))
  if(-not [string]::Equals([IO.Path]::GetFullPath($RequestedPayload),
       $expectedPayload,[StringComparison]::OrdinalIgnoreCase) -or
     -not [string]::Equals([IO.Path]::GetFullPath($RequestedAppRoot),
       $expectedApp,[StringComparison]::OrdinalIgnoreCase)){
    throw 'R85_MOCK_PATH_OUTSIDE_DISPOSABLE_FIXTURE'
  }
  return 'R85_DISPOSABLE_FIXTURE_ONLY'
}
'@
$mocked=$mocked.Substring(0,$preNode.Extent.StartOffset)+$fixtureBoundary+$mocked.Substring($preNode.Extent.EndOffset)
$tokVerify=$null;$errVerify=$null
[void][Management.Automation.Language.Parser]::ParseInput($mocked,[ref]$tokVerify,[ref]$errVerify)
if($errVerify.Count){throw 'R85 MOCK_HELPER_HAS_PARSER_ERRORS'}
$done=$false
try {
    New-Item -ItemType Directory -Path $Payload -Force -ErrorAction Stop|Out-Null
    New-Item -ItemType Directory -Path (Join-Path $App 'SensorBackend\LibreHardwareMonitor-0.9.6') -Force -ErrorAction Stop|Out-Null
    [IO.File]::WriteAllBytes((Join-Path $Payload 'TaskbarMonitorSensorBroker.exe'),[byte[]](1,2,3))
    [IO.File]::WriteAllBytes((Join-Path $Payload 'TaskbarMonitorSensorSupervisor.exe'),[byte[]](1,2,3))
    # Exact fixture-local hashes (NEVER change the running Setup PE trust root).
    # The current Helper must still pin and verify all three sources before
    # the no-PawnIO DEGRADED path; a missing hash is a legitimate hard failure.
    $TestBrokerSHA=(Get-FileHash -LiteralPath (Join-Path $Payload 'TaskbarMonitorSensorBroker.exe') -Algorithm SHA256).Hash
    $TestSupervisorSHA=(Get-FileHash -LiteralPath (Join-Path $Payload 'TaskbarMonitorSensorSupervisor.exe') -Algorithm SHA256).Hash
    [IO.File]::WriteAllBytes((Join-Path $Payload 'LibreHardwareMonitor.zip'),[byte[]](1,2,3))
    $TestBackendSHA=(Get-FileHash -LiteralPath (Join-Path $Payload 'LibreHardwareMonitor.zip') -Algorithm SHA256).Hash
    [IO.File]::WriteAllBytes((Join-Path $App 'SensorBackend\LibreHardwareMonitor-0.9.6\LibreHardwareMonitorLib.dll'),[byte[]](1,2,3))
    [IO.File]::WriteAllText($Mock,$mocked,[Text.UTF8Encoding]::new($false))
    # A deliberately invalid hash must fail closed before even the synthetic
    # fixture log is created, proving the production gate was not mocked away.
    $wrongHash='0'*64
    $rejected=@(& pwsh -NoProfile -File $Mock -Mode Install -PayloadDir $Payload -AppRoot $App -UserId 'R85_TEST_FIXTURE_NO_DRIVER' -ExpectedBrokerSHA256 $wrongHash -ExpectedSupervisorSHA256 $TestSupervisorSHA -ExpectedBackendZipSHA256 $TestBackendSHA 2>&1 | Out-String)
    if($LASTEXITCODE -eq 0 -or
       $rejected -notmatch 'SENSOR_RESOURCE_SHA256_MISMATCH' -or
       (Test-Path -LiteralPath $Log) -or (Test-Path -LiteralPath $Result)){
       throw 'R85 SYNTHETIC HASH MISMATCH WAS NOT REJECTED PREWRITE'
    }
    $exec=@(& pwsh -NoProfile -File $Mock -Mode Install -PayloadDir $Payload -AppRoot $App -UserId 'R85_TEST_FIXTURE_NO_DRIVER' -ExpectedBrokerSHA256 $TestBrokerSHA -ExpectedSupervisorSHA256 $TestSupervisorSHA -ExpectedBackendZipSHA256 $TestBackendSHA)
    if($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $Result)){throw 'R85 MOCK HOST SENSOR HELPER FAILED'}
    $receipt=Get-Content -LiteralPath $Result -Raw|ConvertFrom-Json
    if($receipt.Status -cne 'DEGRADED' -or
       $receipt.PawnIOStatus -cne 'EXTERNAL_INSTALL_REQUIRED' -or
       $receipt.SensorHealthy -ne $false -or
       $receipt.TaskInstalled -ne $false -or
       $receipt.RebootRequired -ne $false -or
       $receipt.RollbackPerformed -ne $false -or
       $receipt.Architecture -cne 'PAWNIO_EXTERNAL_INSTALL_REQUIRED' -or
       $receipt.Message -notmatch 'https://github.com/namazso/PawnIO.Setup/releases/tag/2.2.0'){
       throw 'R85 MISSING PAWNIO DID NOT FAIL SAFE'
    }
    $lograw=Get-Content -LiteralPath $Log -Raw
    if($lograw -match 'PAWNIO_INSTALL_START|ROLLBACK_CAPTURE|SENSOR_PROCESS_DRAIN|REGISTER_TASK'){throw 'R85 PROTECTED MUTATION WAS ATTEMPTED'}
    $files=@(Get-ChildItem -LiteralPath $Base -Recurse -File)
    $allowed=@(
      'payload\TaskbarMonitorSensorBroker.exe','payload\TaskbarMonitorSensorSupervisor.exe',
      'payload\LibreHardwareMonitor.zip',
      'local_app\SensorBackend\LibreHardwareMonitor-0.9.6\LibreHardwareMonitorLib.dll',
      'local_app\Logs\sensor_install_result.json','local_app\Logs\sensor_install.log',
      'helper_mocked_pawnio_discovery.ps1')
    if($files.Count -ne $allowed.Count -or @($files|Where-Object {$_.FullName.Substring($Base.Length+1) -notin $allowed}).Count -ne 0){throw 'R85 UNKNOWN FIXTURE FILES'}
    Write-Output 'R85_MISSING_PAWNIO_DEGRADED_FAIL_CLOSED_NO_DRIVER_INSTALL_NO_ROLLBACK_NO_OS_CHANGE=PASS'
    $done=$true
} finally {
    if($done){
        # Only this preflight-owned, exact-path fixture tree is removed.
        Remove-Item -LiteralPath $Base -Recurse -Force -ErrorAction Stop
        if(Test-Path -LiteralPath $Base){throw 'R85 FIXTURE CLEANUP FAILED'}
    }else{
        Write-Warning ('R85 TEST FAILED; exact diagnostic fixture preserved at '+$Base)
    }
}
exit 0
