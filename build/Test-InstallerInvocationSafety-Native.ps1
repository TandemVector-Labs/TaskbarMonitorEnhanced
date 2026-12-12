[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if($PSVersionTable.PSEdition -cne 'Desktop' -or
   $env:GITHUB_ACTIONS -cne 'true' -or
   $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
   $env:RUNNER_OS -cne 'Windows' -or
   [string]::IsNullOrWhiteSpace($env:GITHUB_SHA) -or
   [string]::IsNullOrWhiteSpace($env:GITHUB_RUN_ID) -or
   [string]::IsNullOrWhiteSpace($env:GITHUB_RUN_ATTEMPT) -or
   [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) {
    throw 'TBME_INSTALLER_INVOCATIONS_DISPOSABLE_HOSTED_WINDOWS_ONLY'
}
$root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$setup=Join-Path $root 'build\_out\Setup\TaskbarMonitorEnhanced_Setup_1.7.2.exe'
$main=Join-Path $root 'build\_out\App\TaskbarMonitorEnhanced.exe'
$src=Join-Path $root 'installer\TaskbarMonitorEnhanced_Setup.cs'
if(-not [IO.File]::Exists($setup) -or -not [IO.File]::Exists($main) -or
   -not [IO.File]::Exists($src)){throw 'TBME_MISSING_EXACT_COMPILED_SETUP_OR_SOURCE'}
$source=[IO.File]::ReadAllText($src)
foreach($unsafe in @('Path.Combine(Path.GetTempPath(),"tbme_cleanup_"+Guid','-ExecutionPolicy Bypass -File',
  'Process.Start(AppExe)','rmdir /s /q','new ProcessStartInfo("cmd.exe"')){
  if($source.IndexOf($unsafe,[StringComparison]::OrdinalIgnoreCase) -ge 0){
    throw ('TBME_INSTALLER_LEGACY_SHELL_SINK_REMAINED_'+$unsafe)
  }
}
$asm=[Reflection.Assembly]::LoadFile([IO.Path]::GetFullPath($setup))
$type=$asm.GetType('SetupProgram',$true)
$flags=[Reflection.BindingFlags]'Static,NonPublic'
function Method([string]$name,[Type[]]$types){
  $m=$type.GetMethod($name,$flags,$null,$types,$null)
  if(-not $m){throw ('TBME_SETUP_METHOD_MISSING_'+$name)}
  return $m
}
function Reject([string]$label,[Reflection.MethodInfo]$method,[object[]]$probeArgs,[string]$needle){
  if($probeArgs.Count -ne $method.GetParameters().Count){
    throw ('TBME_TEST_FIXTURE_ARGUMENT_COUNT_INVALID_'+$label)
  }
  $rejected=$false
  try{$null=$method.Invoke($null,$probeArgs)}
  catch{
    if($_.Exception.GetBaseException().Message -like ('*'+$needle+'*')){$rejected=$true}else{throw}
  }
  if(-not $rejected){throw ('TBME_NEGATIVE_ADMISSION_FAILED_'+$label)}
}
$elev=Method 'BuildElevatedSensorProcessInfo' ([Type[]]@([string],[string],[string],[string]))
$cleanup=Method 'BuildDeferredUninstallCleanupProcessInfo' ([Type[]]@([string],[int],[long]))
$pinned=Method 'OpenPinnedVerifiedMainForLaunch' ([Type[]]@([string],[string],[string]))
$launch=Method 'BuildPinnedMainProcessInfo' ([Type[]]@([IO.FileStream],[string]))
$pinAnc=Method 'PinMainLaunchAncestors' ([Type[]]@([string]))
if(-not $source.Contains('using(MainLaunchDirectoryPins directoryPins=PinMainLaunchAncestors(AppExe))')){
 throw 'TBME_MAIN_LAUNCH_ANCESTOR_PINS_NOT_WIRED'
}
$hash=Method 'Sha256Resource' ([Type[]]@([string]))
$appProperty=$type.GetProperty('AppRoot',$flags)
if(-not $appProperty){throw 'TBME_CANONICAL_APPROOT_MISSING'}
$app=[string]$appProperty.GetValue($null,$null)
if(-not [IO.Path]::IsPathRooted($app)){throw 'TBME_NONCANONICAL_APPROOT'}
$rootMethod=Method 'CanonicalAppRootFromKnownFolders' ([Type[]]@([string],[string]))
$knownLocal=[Environment]::GetFolderPath('LocalApplicationData')
$knownProfile=[Environment]::GetFolderPath('UserProfile')
$canonicalRoot=[string]$rootMethod.Invoke($null,[object[]]@([string]$knownLocal,[string]$knownProfile))
if(-not [string]::Equals($canonicalRoot,$app,[StringComparison]::OrdinalIgnoreCase)){
 throw 'TBME_KNOWNFOLDER_CANONICAL_ROOT_DIFFERS_FROM_PRODUCTION'
}
Reject 'REDIRECTED_LOCALAPPDATA' $rootMethod ([object[]]@([string](Join-Path $knownProfile 'AppData\Roaming'),[string]$knownProfile)) 'LocalAppData is not the canonical'
Reject 'UNC_KNOWNFOLDER' $rootMethod ([object[]]@([string]'\\malicious\share',[string]$knownProfile)) 'rejects UNC'
$hostExe=Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
if(-not [IO.File]::Exists($hostExe)){throw 'TBME_OS_POWERSHELL_NOT_PRESENT'}
$payload=Join-Path ([IO.Path]::GetFullPath($env:RUNNER_TEMP)) 'no-execution-sensor-payload'
$untrustedUser="user' ; Write-Host NOT_EXECUTED & |"
$psi=[Diagnostics.ProcessStartInfo]$elev.Invoke($null,[object[]]@(
   [string]'Install',[string]$payload,[string]$app,[string]$untrustedUser))
if(-not [string]::Equals($psi.FileName,$hostExe,[StringComparison]::OrdinalIgnoreCase) -or
   $psi.Verb -cne 'runas' -or -not $psi.UseShellExecute){
  throw 'TBME_ELEVATED_PINNED_HOST_OR_ENCODED_COMMAND_REFUSED'
}
# R304's exact two safe in-memory PE-helper transports differ only with size.
$encodedPrefix='-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand '
$rawPrefix='-NoProfile -NonInteractive -WindowStyle Hidden -Command '
if($psi.Arguments.StartsWith($encodedPrefix,[StringComparison]::Ordinal) -and
   $psi.Arguments.Length -le 32080){
  $base64=$psi.Arguments.Substring($encodedPrefix.Length)
  $decoded=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($base64))
}elseif($psi.Arguments.StartsWith($rawPrefix,[StringComparison]::Ordinal) -and
        $psi.Arguments.Length -le 30000 -and
        $psi.Arguments.EndsWith(' }"',[StringComparison]::Ordinal)){
  $decoded=$psi.Arguments.Substring($rawPrefix.Length)
  if(-not $decoded.StartsWith('"& { ',[StringComparison]::Ordinal)){
    throw 'TBME_ELEVATED_COMMAND_WRAPPER_INVALID'
  }
}else{
  throw 'TBME_ELEVATED_PINNED_HOST_OR_ENCODED_COMMAND_REFUSED'
}
$userBase64=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($untrustedUser))
$payloadBase64=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($payload))
$trustedHashes=@(
 [string]$hash.Invoke($null,[object[]]@([string]'Payload.TaskbarMonitorSensorBroker.exe')),
 [string]$hash.Invoke($null,[object[]]@([string]'Payload.TaskbarMonitorSensorSupervisor.exe')),
 [string]$hash.Invoke($null,[object[]]@([string]'Payload.LibreHardwareMonitor.zip'))
)
foreach($digest in $trustedHashes){
 if($digest -cnotmatch '^[0-9A-F]{64}$'){throw 'TBME_PINNED_RESOURCE_SHA256_NOT_IMMUTABLE_HEX'}
}
$expectedArgs=" -ExpectedBrokerSHA256 '"+$trustedHashes[0]+"' -ExpectedSupervisorSHA256 '"+$trustedHashes[1]+"' -ExpectedBackendZipSHA256 '"+$trustedHashes[2]+"'"
$fixedDecoder='function d($s){[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s))}'
$expectedUserToken='$u=d('+[char]39+$userBase64+[char]39+')'
if(-not $decoded.Contains($userBase64) -or -not $decoded.Contains($payloadBase64) -or
   -not $decoded.Contains($fixedDecoder) -or
   -not $decoded.Contains($expectedUserToken) -or
   $decoded.Contains($untrustedUser) -or
   -not $decoded.Contains($expectedArgs) -or
   $decoded.Contains(' -File ') -or $decoded.Contains('ExecutionPolicy Bypass')){
   throw 'TBME_ELEVATED_CALLER_INPUT_ESCAPED_BASE64_TRANSPORT'
}
'TBME_PE_EXPECTED_HASH_ARGS_DATA_ONLY_PASS Cases=3 NO_EXECUTION'
Reject 'BAD_MODE' $elev ([object[]]@([string]'Install;echo',[string]$payload,[string]$app,[string]'normal')) 'Unexpected elevated sensor mode'
Reject 'EMPTY_USER' $elev ([object[]]@([string]'Install',[string]$payload,[string]$app,[string]'')) 'argument missing'
$checks=7
$process=[Diagnostics.Process]::GetCurrentProcess()
try{
 $ownerPi=[Diagnostics.ProcessStartInfo]$cleanup.Invoke($null,[object[]]@(
    [string]$app,[int]$process.Id,[long]$process.StartTime.ToUniversalTime().Ticks))
 if($ownerPi.UseShellExecute -or $ownerPi.FileName -cne $hostExe -or
    $ownerPi.Arguments -notmatch '^-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand '){
    throw 'TBME_DEFERRED_CLEANUP_SHELL_EXECUTION_OR_UNPINNED_HOST'
 }
 $cleanupScript=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String(
    $ownerPi.Arguments.Split(' ')[-1]))
 $rootB64=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($app))
 if($cleanupScript.Contains($rootB64) -or
    $cleanupScript.Contains('__ROOT_B64__') -or
    -not $cleanupScript.Contains('$expectedLocal=') -or
    -not $cleanupScript.Contains('$expectedRoot=') -or
    -not $cleanupScript.Contains('Get-ItemProperty -LiteralPath $profileKey -ErrorAction Stop') -or
    -not $cleanupScript.Contains('TBME_CLEANUP_PROFILE_REGISTRY_MISSING') -or
    -not $cleanupScript.Contains('$registeredProfile=') -or
    -not $cleanupScript.Contains('[string]::Equals($profile,$registeredProfile') -or
    -not $cleanupScript.Contains('TBME_CLEANUP_ROOT_NOT_CANONICAL') -or
    -not $cleanupScript.Contains('TBME_CLEANUP_ANCESTOR_REPARSE') -or
    -not $cleanupScript.Contains('TBME_CLEANUP_PATH_ESCAPED_OWNER_ROOT') -or
    -not $cleanupScript.Contains('TBME_CLEANUP_WRONG_EFFECTIVE_TOKEN') -or
    -not $cleanupScript.Contains('TBMEDeferredDirectoryLeaseSet')){
    throw 'TBME_DEFERRED_CLEANUP_REQUIRED_GUARDS_MISSING'
 }
 Reject 'WRONG_OWNER_ROOT' $cleanup ([object[]]@([string]$payload,[int]$process.Id,
    [long]$process.StartTime.ToUniversalTime().Ticks)) 'exact owner root'
 Reject 'INVALID_PARENT_PID' $cleanup ([object[]]@([string]$app,[int]0,
    [long]$process.StartTime.ToUniversalTime().Ticks)) 'parent identity'
 $checks+=4
}finally{$process.Dispose()}
$fixture=Join-Path ([IO.Path]::GetFullPath($env:RUNNER_TEMP)) ('tbme-invocation-'+$env:GITHUB_RUN_ID+'-'+$env:GITHUB_RUN_ATTEMPT)
if([IO.Directory]::Exists($fixture) -or [IO.File]::Exists($fixture)){
 throw 'TBME_INVOCATION_TEST_PATH_ALREADY_OCCUPIED'
}
[void][IO.Directory]::CreateDirectory($fixture)
try{
 # Two real NTFS junction negatives, isolated under the GitHub-hosted runner Temp.
 # The canonical user root and canonical sensor Temp must reject reparse points
 # before returning a destination. Never launch Setup, PowerShell/UAC, or Main.
 $fakeProfile=Join-Path $fixture 'synthetic-owner'
 $fakeAppData=Join-Path $fakeProfile 'AppData'
 $fakeLocal=Join-Path $fakeAppData 'Local'
 $fakeTarget=Join-Path $fixture 'junction-target'
 [void][IO.Directory]::CreateDirectory($fakeAppData)
 [void][IO.Directory]::CreateDirectory($fakeTarget)
 $tempMethod=Method 'CanonicalSensorTempFromKnownFolders' ([Type[]]@([string],[string]))
 $null=New-Item -ItemType Junction -Path $fakeLocal -Target $fakeTarget -ErrorAction Stop
 try{
  Reject 'LOCALAPPDATA_JUNCTION' $rootMethod ([object[]]@([string]$fakeLocal,[string]$fakeProfile)) 'reparse point'
 }finally{
  [IO.Directory]::Delete($fakeLocal)
 }
 [void][IO.Directory]::CreateDirectory($fakeLocal)
 $fakeTemp=Join-Path $fakeLocal 'Temp'
 $null=New-Item -ItemType Junction -Path $fakeTemp -Target $fakeTarget -ErrorAction Stop
 try{
  Reject 'SENSOR_TEMP_JUNCTION' $tempMethod ([object[]]@([string]$fakeLocal,[string]$fakeProfile)) 'reparse point'
 }finally{
  [IO.Directory]::Delete($fakeTemp)
 }
 if(-not [IO.Directory]::Exists($fakeTarget)){
  throw 'TBME_JUNCTION_TARGET_MODIFIED_BY_NEGATIVE_TEST'
 }
 $checks+=2
 $swapParent=Join-Path $fixture 'swap-parent'
 $swapChild=Join-Path $swapParent 'programs'
 [void][IO.Directory]::CreateDirectory($swapChild)
 $swapDestination=$swapParent+'-moved'
 $pinLease=[IDisposable]$pinAnc.Invoke($null,[object[]]@([string](Join-Path $swapChild 'TaskbarMonitorEnhanced.exe')))
 try{
  $renameDenied=$false
  try{[IO.Directory]::Move($swapParent,$swapDestination)}
  catch [IO.IOException]{$renameDenied=$true}
  catch [UnauthorizedAccessException]{$renameDenied=$true}
  if(-not $renameDenied){throw 'TBME_MAIN_PINNED_ANCESTOR_RENAME_ALLOWED'}
 }finally{$pinLease.Dispose()}
 # Discriminating release control: exactly the same synthetic rename is possible
 # once the handles are closed. No installed or unrelated directory is touched.
 [IO.Directory]::Move($swapParent,$swapDestination)
 [IO.Directory]::Move($swapDestination,$swapParent)
 $checks++
 $linkedAncestor=Join-Path $fixture 'pinned-ancestor-junction'
 $null=New-Item -ItemType Junction -Path $linkedAncestor -Target $fakeTarget -ErrorAction Stop
 try{
  Reject 'PINNED_MAIN_ANCESTOR_JUNCTION' $pinAnc ([object[]]@(
   [string](Join-Path $linkedAncestor 'TaskbarMonitorEnhanced.exe'))) 'reparse point'
 }finally{[IO.Directory]::Delete($linkedAncestor)}
 $checks++
 $copy=Join-Path $fixture 'TaskbarMonitorEnhanced.exe'
 [IO.File]::Copy($main,$copy,$false)
 $expected=[string]$hash.Invoke($null,[object[]]@([string]'Payload.TaskbarMonitorEnhanced.exe'))
 $lease=[IO.FileStream]$pinned.Invoke($null,[object[]]@([string]$copy,[string]$fixture,[string]$expected))
 try{
  $direct=[Diagnostics.ProcessStartInfo]$launch.Invoke($null,[object[]]@([IO.FileStream]$lease,[string]$fixture))
  if(-not [string]::Equals($direct.FileName,$copy,[StringComparison]::OrdinalIgnoreCase) -or
     $direct.UseShellExecute -or $direct.Arguments -cne '' -or $direct.ErrorDialog){
    throw 'TBME_MAIN_PINNED_CREATEPROCESS_CONTRACT_FAILED'
  }
  $checks++
  $writeDenied=$false
  try{
   $attempt=[IO.File]::Open($copy,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::ReadWrite)
   $attempt.Dispose()
  }catch [IO.IOException]{$writeDenied=$true}
  if(-not $writeDenied){throw 'TBME_PINNED_MAIN_ALLOWED_EXTERNAL_WRITE'}
  $checks++
  Reject 'WRONG_MAIN_ROOT' $pinned ([object[]]@([string]$copy,[string](Join-Path $fixture 'other'),[string]$expected)) 'escaped the trusted root'
  $checks++
  Reject 'WRONG_MAIN_HASH' $pinned ([object[]]@([string]$copy,[string]$fixture,[string]('F'*64))) 'does not match'
  $checks++
 }finally{$lease.Dispose()}
}finally{[IO.Directory]::Delete($fixture,$true)}
if($checks -ne 19){throw ('TBME_INVOCATION_CHECK_COUNT_'+$checks)}
'TBME_INSTALLER_PINNED_INVOCATION_PASS Cases=19 NO_EXECUTION_OR_OWNER_MUTATION'
