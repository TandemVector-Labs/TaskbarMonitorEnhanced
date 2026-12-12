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
$writeMark='if($StatusPipe -cnotmatch'
$preAt=$source.IndexOf($preCall,[StringComparison]::Ordinal)
$writeAt=$source.IndexOf($writeMark,[StringComparison]::Ordinal)
if($preAt -lt 0 -or $writeAt -lt 0 -or $preAt -ge $writeAt){
    throw 'R85 PRIVILEGED PREFLIGHT NOT BEFORE IPC STATUS CHANNEL'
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
function Invoke-R85FixturePipe([string]$BrokerHash,[bool]$ExpectFrame){
    $pipeName='tbme_sensor_'+[Guid]::NewGuid().ToString('N')
    $nonce=[Guid]::NewGuid().ToString('N')
    $server=[IO.Pipes.NamedPipeServerStream]::new($pipeName,
        [IO.Pipes.PipeDirection]::InOut,1,[IO.Pipes.PipeTransmissionMode]::Byte,
        [IO.Pipes.PipeOptions]::Asynchronous)
    $child=$null
    try{
        $psi=[Diagnostics.ProcessStartInfo]::new()
        $psi.FileName=[Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        $psi.UseShellExecute=$false
        $psi.CreateNoWindow=$true
        $psi.RedirectStandardOutput=$true
        $psi.RedirectStandardError=$true
        $args=@('-NoProfile','-NonInteractive','-File',$Mock,'-Mode','Install',
                '-PayloadDir',$Payload,'-AppRoot',$App,'-UserId',
                'R85_TEST_FIXTURE_NO_DRIVER','-ExpectedBrokerSHA256',$BrokerHash,
                '-ExpectedSupervisorSHA256',$TestSupervisorSHA,
                '-ExpectedBackendZipSHA256',$TestBackendSHA,
                '-StatusPipe',$pipeName,'-StatusNonce',$nonce)
        foreach($arg in $args){[void]$psi.ArgumentList.Add([string]$arg)}
        $child=[Diagnostics.Process]::Start($psi)
        if($null -eq $child){throw 'R85_CHILD_PROCESS_NOT_STARTED'}
        $connection=$server.WaitForConnectionAsync()
        if(-not $ExpectFrame){
            # Invalid immutable PE-resource SHA must be rejected BEFORE the
            # actual Helper opens its status IPC; absence of a handshake is
            # the security success condition, not a missing test response.
            if(-not $child.WaitForExit(12000)){
                throw 'R85_TAMPERED_RESOURCE_CHILD_EXIT_TIMEOUT'
            }
            if($child.ExitCode -eq 0 -or $server.IsConnected){
                throw 'R85_TAMPERED_RESOURCE_REACHED_IPC_OR_EXITED_SUCCESSFULLY'
            }
            return [pscustomobject]@{
                ExitCode=[int]$child.ExitCode
                Stderr=[string]$child.StandardError.ReadToEnd()
                Frame=''
                Nonce=$nonce
            }
        }
        if(-not $connection.Wait(12000)){
            $childError=if($child.HasExited){[string]$child.StandardError.ReadToEnd()}else{'CHILD_STILL_RUNNING'}
            throw ('R85_IPC_TIMEOUT_OR_EARLY_EXIT '+$childError)
        }
        $reader=[IO.StreamReader]::new($server,[Text.Encoding]::UTF8,$false,1024,$true)
        $helloTask=$reader.ReadLineAsync()
        if(-not $helloTask.Wait(6000) -or
           $helloTask.Result -cne ('HELLO|'+$nonce)){
            throw 'R85_IPC_CHILD_NONCE_HANDSHAKE_FAILED'
        }
        $ack=[Text.Encoding]::UTF8.GetBytes(('ACK|'+$nonce+[char]10))
        $server.Write($ack,0,$ack.Length)
        $server.Flush()
        $frame=$null
        if($ExpectFrame){
            $frameTask=$reader.ReadLineAsync()
            if(-not $frameTask.Wait(12000)){throw 'R85_IPC_RESULT_TIMEOUT'}
            $frame=$frameTask.Result
        }
        if(-not $child.WaitForExit(12000)){throw 'R85_FIXTURE_CHILD_EXIT_TIMEOUT'}
        return [pscustomobject]@{
            ExitCode=[int]$child.ExitCode
            Stderr=[string]$child.StandardError.ReadToEnd()
            Frame=[string]$frame
            Nonce=$nonce
        }
    }finally{
        if($child){
            if(-not $child.HasExited){try{$child.Kill();$child.WaitForExit(2000)|Out-Null}catch{}}
            $child.Dispose()
        }
        $server.Dispose()
    }
}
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
    # R080 integration: run the REAL Helper (only account and PawnIO
    # discovery mocked inside this isolated fixture), not a simulated result.
    # A new ephemeral pipe authenticates each test child and receives the
    # production bounded frame. The parent alone writes fixture-owned Logs.
    $bad=Invoke-R85FixturePipe $wrongHash $false
    if($bad.ExitCode -eq 0 -or
       $bad.Stderr -notmatch 'SENSOR_RESOURCE_SHA256_MISMATCH' -or
       (Test-Path -LiteralPath $Log) -or (Test-Path -LiteralPath $Result)){
        throw 'R85 SYNTHETIC HASH MISMATCH WAS NOT REJECTED PREWRITE'
    }
    $good=Invoke-R85FixturePipe $TestBrokerSHA $true
    if($good.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($good.Frame)){
        throw ('R85 MOCK HOST SENSOR HELPER FAILED '+$good.Stderr)
    }
    $parts=$good.Frame.Split('|')
    if($parts.Count -ne 4 -or $parts[0] -cne 'TBME80' -or
       $parts[1] -cne $good.Nonce){throw 'R85 IPC_RESULT_FRAME_INVALID'}
    $json=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($parts[2]))
    $logText=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($parts[3]))
    if($json.Length -gt 10000 -or $logText.Length -gt 25000 -or
       $json.Length -lt 30 -or (Test-Path -LiteralPath $Log) -or
       (Test-Path -LiteralPath $Result)){
        throw 'R85_IPC_STATUS_SIZE_OR_PREWRITE_BOUNDARY_REFUSED'
    }
    # This is an asInvoker test-harness fixture only. Neither UAC nor
    # ProgramFiles/owner status files are touched. The real PE-Setup
    # receiver and typed schema are separately tested by R080/R090.
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $Result))
    [IO.File]::WriteAllText($Result,$json,[Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText($Log,$logText,[Text.UTF8Encoding]::new($false))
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
