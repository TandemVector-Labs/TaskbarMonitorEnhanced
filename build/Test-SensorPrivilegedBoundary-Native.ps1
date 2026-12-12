[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if($PSVersionTable.PSEdition -cne 'Desktop' -or
 $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
 $env:RUNNER_OS -cne 'Windows' -or [string]::IsNullOrWhiteSpace($env:GITHUB_SHA) -or
 [string]::IsNullOrWhiteSpace($env:GITHUB_RUN_ID) -or
 [string]::IsNullOrWhiteSpace($env:GITHUB_RUN_ATTEMPT) -or
 [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)){
 throw 'TBME_PRIVILEGED_BOUNDARY_HOSTED_WINDOWS_ONLY'
}
$repo=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$helper=Join-Path $repo 'installer\TBME_Setup_Elevated_Helper.ps1'
$setup=Join-Path $repo 'build\_out\Setup\TaskbarMonitorEnhanced_Setup_1.7.2.exe'
if(-not [IO.File]::Exists($helper) -or -not [IO.File]::Exists($setup)){
 throw 'TBME_PRIVILEGED_BOUNDARY_SOURCE_OR_COMPILED_SETUP_MISSING'
}
$raw=[IO.File]::ReadAllText($helper)
$entry='$validatedSensorSid=Assert-SensorPrivilegedBoundary $Mode $PayloadDir $AppRoot $UserId'
$write='if($StatusPipe -cnotmatch'
$idx=$raw.IndexOf($entry,[StringComparison]::Ordinal)
$at=$raw.IndexOf($write,[StringComparison]::Ordinal)
if($idx -lt 0 -or $at -lt 0 -or $idx -ge $at){
 throw 'TBME_PRIVILEGED_BOUNDARY_NOT_BEFORE_IPC_HANDSHAKE'
}
$tokens=$null;$errors=$null
[void][Management.Automation.Language.Parser]::ParseFile($helper,[ref]$tokens,[ref]$errors)
if($errors.Count){throw ('TBME_PRIVILEGED_SOURCE_PARSE_ERROR_'+$errors[0].Message)}
$assembly=[Reflection.Assembly]::LoadFile([IO.Path]::GetFullPath($setup))
$type=$assembly.GetType('SetupProgram',$true)
$flags=[Reflection.BindingFlags]'Static,NonPublic'
$method=$type.GetMethod('BuildElevatedHelperCommand',$flags,$null,
 [Type[]]@([string],[string],[string],[string]),$null)
if(-not $method){throw 'TBME_BUILT_SETUP_BOOTSTRAP_ABSENT'}
$profile=[Environment]::GetFolderPath('UserProfile')
$app=Join-Path $profile 'AppData\Local\TaskbarMonitorEnhanced'
$payload=Join-Path ([IO.Path]::GetFullPath($env:RUNNER_TEMP)) 'no-execution-sensor-payload'
$resourceHash=$type.GetMethod('Sha256Resource',$flags,$null,[Type[]]@([string]),$null)
if(-not $resourceHash){throw 'TBME_EMBEDDED_RESOURCE_HASH_API_MISSING'}
$expectedHashes=@(
 [string]$resourceHash.Invoke($null,[object[]]@([string]'Payload.TaskbarMonitorSensorBroker.exe')),
 [string]$resourceHash.Invoke($null,[object[]]@([string]'Payload.TaskbarMonitorSensorSupervisor.exe')),
 [string]$resourceHash.Invoke($null,[object[]]@([string]'Payload.LibreHardwareMonitor.zip'))
)
$cmd=[string]$method.Invoke($null,[object[]]@([string]'Install',
 [string]$payload,[string]$app,[string]'NeverALegitimateUser'))
$encodedPrefix='-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand '
$commandPrefix='-NoProfile -NonInteractive -WindowStyle Hidden -Command '
if($cmd.StartsWith($encodedPrefix,[StringComparison]::Ordinal)){
 $bootstrap=[Text.Encoding]::Unicode.GetString(
  [Convert]::FromBase64String($cmd.Substring($encodedPrefix.Length)))
}elseif($cmd.StartsWith($commandPrefix,[StringComparison]::Ordinal)){
 $bootstrap=$cmd.Substring($commandPrefix.Length)
}else{throw 'TBME_BOOTSTRAP_NOT_SAFE_BOUNDED_TRANSPORT'}
$pattern='(?m)^[$]blob=\[Convert\]::FromBase64String\(' + "'([^']+)'" + '\)'
$found=[regex]::Match($bootstrap,$pattern)
if(-not $found.Success){throw 'TBME_EMBEDDED_HELPER_COMPRESSED_BLOB_NOT_FOUND'}
$bytes=[Convert]::FromBase64String($found.Groups[1].Value)
$mem=[IO.MemoryStream]::new($bytes)
$zip=[IO.Compression.GZipStream]::new($mem,[IO.Compression.CompressionMode]::Decompress)
$reader=[IO.StreamReader]::new($zip,[Text.Encoding]::UTF8)
try{$compact=$reader.ReadToEnd()}finally{$reader.Dispose();$zip.Dispose();$mem.Dispose()}
$tokens=$null;$errors=$null
[void][Management.Automation.Language.Parser]::ParseInput($compact,[ref]$tokens,[ref]$errors)
if($errors.Count){throw ('TBME_COMPACTED_HELPER_PARSE_ERROR_'+$errors[0].Message)}
if(-not $compact.Contains($entry)){throw 'TBME_EMBEDDED_HELPER_MISSING_ACCOUNT_CHECK'}
foreach($hash in $expectedHashes){
 if($hash -cnotmatch '^[0-9A-F]{64}$' -or -not $bootstrap.Contains($hash)){
  throw 'TBME_EXPECTED_PE_HASH_NOT_TRANSPORTED_TO_ELEVATED_HELPER'
 }
}
if(-not $compact.Contains('SENSOR_RESOURCE_SHA256_MISMATCH') -or
   -not $compact.Contains('Copy-VerifiedSensorResource') -or
   -not $compact.Contains('Expand-VerifiedSensorBackend')){
 throw 'TBME_PINNED_RESOURCE_ADMISSION_MISSING'
}
$compactEntry=$compact.IndexOf($entry,[StringComparison]::Ordinal)
$compactWrite=$compact.IndexOf($write,[StringComparison]::Ordinal)
if($compactWrite -lt 0 -or $compactEntry -ge $compactWrite){
 throw 'TBME_COMPACTED_PREWRITE_IPC_ORDER_INVALID'
}
# Distinct no-execution UAC command-transport negative gate: a deliberately
# hostile oversized UserId must remain UTF-8/Base64 *data* even in the
# PowerShell 5.1 -Command fallback. Never run this generated command or UAC.
$hostileUser='name''"; & Write-Output TBME_INJECTION; #'+('X'*3072)
$fallback=[string]$method.Invoke($null,[object[]]@(
 [string]'Install',[string]$payload,[string]$app,[string]$hostileUser))
if(-not $fallback.StartsWith($commandPrefix,[StringComparison]::Ordinal)){
 throw 'TBME_LONG_UAC_COMMAND_FALLBACK_NOT_REACHED'
}
$body=$fallback.Substring($commandPrefix.Length)
if(-not $body.StartsWith('"& { ',[StringComparison]::Ordinal) -or
   -not $body.EndsWith(' }"',[StringComparison]::Ordinal)){
 throw 'TBME_LONG_UAC_COMMAND_SCRIPT_WRAPPER_INVALID'
}
$body=$body.Substring(1,$body.Length-2)
$hostileB64=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($hostileUser))
# R080 uses a fixed, source-embedded UTF-8/Base64 decoder helper, while the
# earlier transport inlined the same call. Require this EXACT decoder body,
# the hostile value only as opaque Base64 data, and absence of raw tokens.
$trustedDecoder='function d($s){[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s))}'
if($body.Contains($hostileUser) -or
   -not $body.Contains("d('"+$hostileB64+"')") -or
   -not $body.Contains($trustedDecoder)){
 throw 'TBME_LONG_UAC_USER_ESCAPED_BASE64_DATA_ONLY_TRANSPORT'
}
$astTokens=$null;$astErrors=$null
[void][Management.Automation.Language.Parser]::ParseInput($body,[ref]$astTokens,[ref]$astErrors)
if(@($astErrors).Count){throw ('TBME_LONG_UAC_FALLBACK_PARSE_ERROR_'+$astErrors[0].Message)}
$limitRejected=$false
try{
 $null=$method.Invoke($null,[object[]]@(
  [string]'Install',[string]$payload,[string]$app,[string]('X'*4097)))
}catch{
 if($_.Exception.GetBaseException().Message -like '*argument missing or too long*'){
  $limitRejected=$true
 }else{throw}
}
if(-not $limitRejected){throw 'TBME_OVERSIZED_UAC_ARGUMENT_NOT_REJECTED'}
'TBME_UAC_FALLBACK_DATA_ONLY_PASS Cases=2 NO_UAC_OR_CODE_EXECUTION'
$ps=Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
if(-not [IO.File]::Exists($ps)){throw 'TBME_WINPS_51_NOT_FOUND'}
$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$otherSid='S-1-5-21-111111111-222222222-333333333-1001'
$fixture=Join-Path ([IO.Path]::GetFullPath($env:RUNNER_TEMP)) (
 'tbme-sensor-boundary-'+$env:GITHUB_RUN_ID+'-'+$env:GITHUB_RUN_ATTEMPT)
if([IO.File]::Exists($fixture) -or [IO.Directory]::Exists($fixture)){
 throw 'TBME_BOUNDARY_SYNTHETIC_PATH_ALREADY_EXISTS'
}
$badTemp=Join-Path $fixture 'outside-profile'
$cases=@(
 @{Name='SYSTEM_SID';User='S-1-5-18';Root=$app;Payload=$badTemp;Expected='SENSOR_BOUNDARY_USER_ID_UNRESOLVABLE'},
 @{Name='WRONG_ELEVATED_IDENTITY';User=$otherSid;Root=$app;Payload=$badTemp;Expected='SENSOR_BOUNDARY_ELEVATED_TOKEN_ACCOUNT_MISMATCH'},
 @{Name='FOREIGN_APPROOT';User=$sid;Root=$fixture;Payload=$badTemp;Expected='SENSOR_BOUNDARY_APP_ROOT_OUTSIDE_USER_PROFILE'},
 @{Name='OUTSIDE_TEMP';User=$sid;Root=$app;Payload=$badTemp;Expected='SENSOR_BOUNDARY_PAYLOAD_OUTSIDE_USER_TEMP'}
)
$count=0
foreach($case in $cases){
 # All inputs deliberately fail preflight. Never run UAC or privileged payload.
 $priorPreference=$ErrorActionPreference
 try {
  # WinPS 5.1 promotes expected child stderr to NativeCommandError under Stop.
  $ErrorActionPreference='Continue'
  $output=(& $ps -NoProfile -NonInteractive -File $helper -Mode Install -PayloadDir ([string]$case.Payload) -AppRoot ([string]$case.Root) -UserId ([string]$case.User) 2>&1 | Out-String)
  $childExit=$LASTEXITCODE
 }finally{$ErrorActionPreference=$priorPreference}
 if($childExit -eq 0 -or
    $output.IndexOf([string]$case.Expected,[StringComparison]::Ordinal) -lt 0){
  throw ('TBME_PREWRITE_NEGATIVE_FAILED_'+$case.Name+' '+$output)
 }
 $count++
}
if([IO.File]::Exists($fixture) -or [IO.Directory]::Exists($fixture)){
 throw 'TBME_PRIVILEGED_BOUNDARY_NEGATIVE_CREATED_FILES'
}
if($count -ne 4){throw 'TBME_PRIVILEGED_BOUNDARY_COUNT'}
'TBME_PRIVILEGED_PREWRITE_BOUNDARY_PASS Cases=4 NO_UAC_OR_OWNER_MUTATION'
# R080: protected Helper never creates or opens user-owned Logs files.
foreach($forbidden in @('New-Item -ItemType Directory -Force -Path $LogsRoot',
  'Add-Content -LiteralPath $LogPath','Set-Content -LiteralPath $ResultPath')){
 if($raw.Contains($forbidden) -or $compact.Contains($forbidden)){
  throw 'TBME_ELEVATED_PERUSER_LOG_WRITE_REINTRODUCED'
 }
}
if(-not $compact.Contains('SENSOR_STATUS_CHANNEL_REQUIRED') -or
   -not $compact.Contains('SENSOR_STATUS_FRAME_TOO_LARGE')){
 throw 'TBME_IPC_STATUS_INTEGRITY_NOT_EMBEDDED'
}
'TBME_AUTHENTICATED_IPC_ONLY_PREWRITE_SOURCE_PASS Cases=3'

# Valid-SID, valid-root negative. Use only disposable hosted Windows user Temp.
# Neither UAC nor the injected executable is ever invoked.
$canonicalTemp=Join-Path ([Environment]::GetFolderPath('UserProfile')) 'AppData\Local\Temp'
if(-not [IO.Directory]::Exists($canonicalTemp)){throw 'TBME_CANONICAL_TEMP_UNAVAILABLE'}
$fakePayload=Join-Path $canonicalTemp ('tbme_setup_'+[Guid]::NewGuid().ToString('N'))
if([IO.Directory]::Exists($fakePayload)){throw 'TBME_PAWN_NEGATIVE_COLLISION'}
[void][IO.Directory]::CreateDirectory($fakePayload)
$logFile=Join-Path $app 'Logs\sensor_install.log'
$originalLogExists=[IO.File]::Exists($logFile)
$originalLogHash=if($originalLogExists){(Get-FileHash -LiteralPath $logFile).Hash}else{''}
try{
 [IO.File]::WriteAllBytes((Join-Path $fakePayload 'PawnIO_setup.exe'),
   [byte[]]@(0x4D,0x5A,0x00,0x00))
 $priorPreference=$ErrorActionPreference
 try{
  $ErrorActionPreference='Continue'
  $blocked=(& $ps -NoProfile -NonInteractive -File $helper -Mode Install -PayloadDir $fakePayload -AppRoot $app -UserId $sid 2>&1 | Out-String)
  $exitCode=$LASTEXITCODE
 }finally{$ErrorActionPreference=$priorPreference}
 if($exitCode -eq 0 -or
   $blocked.IndexOf('SENSOR_UNTRUSTED_PAWNIO_PAYLOAD_REFUSED',[StringComparison]::Ordinal) -lt 0){
  throw ('TBME_PAWNIO_INJECTED_ELEVATED_BINARY_NOT_REJECTED '+$blocked)
 }
 if(([IO.File]::Exists($logFile) -ne $originalLogExists) -or
   ($originalLogExists -and (Get-FileHash -LiteralPath $logFile).Hash -cne $originalLogHash)){
  throw 'TBME_PAWNIO_PREWRITE_NEGATIVE_MODIFIED_LOG'
 }
}finally{[IO.Directory]::Delete($fakePayload,$true)}
'TBME_PAWNIO_INJECTION_PREWRITE_BLOCK_PASS Cases=1 NO_UAC_OR_OWNER_MUTATION'
# Genuine disposable Windows hosted tamper negative: corrupt PE-staged broker,
# require refusal BEFORE elevated logs, ProgramFiles, tasks, or OS/UAC mutation.
$staged=Join-Path $canonicalTemp ('tbme_setup_'+[Guid]::NewGuid().ToString('N'))
if([IO.Directory]::Exists($staged)){throw 'TBME_HASH_STAGE_COLLISION'}
[void][IO.Directory]::CreateDirectory($staged)
try{
 [IO.File]::WriteAllBytes((Join-Path $staged 'TaskbarMonitorSensorBroker.exe'),
    [byte[]]@(0x4D,0x5A,0x42,0x41,0x44))
 $previous=$ErrorActionPreference
 try{
  $ErrorActionPreference='Continue'
  $out=(& $ps -NoProfile -NonInteractive -File $helper -Mode Install -PayloadDir $staged -AppRoot $app -UserId $sid -ExpectedBrokerSHA256 ([string]$expectedHashes[0]) -ExpectedSupervisorSHA256 ([string]$expectedHashes[1]) -ExpectedBackendZipSHA256 ([string]$expectedHashes[2]) 2>&1 | Out-String)
  $resultCode=$LASTEXITCODE
 }finally{$ErrorActionPreference=$previous}
 if($resultCode -eq 0 -or
    $out.IndexOf('SENSOR_RESOURCE_SHA256_MISMATCH',[StringComparison]::Ordinal) -lt 0){
  throw ('TBME_TAMPERED_RESOURCE_NOT_REJECTED '+$out)
 }
 if(([IO.File]::Exists($logFile) -ne $originalLogExists) -or
    ($originalLogExists -and (Get-FileHash -LiteralPath $logFile).Hash -cne $originalLogHash)){
  throw 'TBME_TAMPERED_RESOURCE_PREWRITE_LOG_MODIFIED'
 }
}finally{[IO.Directory]::Delete($staged,$true)}
'TBME_PE_RESOURCE_HASH_PREWRITE_PASS Cases=1 NO_UAC_OR_PRIVILEGED_MUTATION'
# Separate hosted-only positive and negative resource lease tests. We only
# dot-source named helper function definitions from trusted repository text;
# the elevated script's top-level mutation path is NEVER invoked.
$definitions=@(
 'Assert-SensorBoundaryNoReparse',
 'Open-VerifiedSensorResource',
 'Copy-VerifiedSensorResource',
 'Expand-VerifiedSensorBackend'
)
$helperTokens=$null;$helperErrors=$null
$helperAst=[Management.Automation.Language.Parser]::ParseFile($helper,[ref]$helperTokens,[ref]$helperErrors)
if(@($helperErrors).Count){throw 'TBME_RESOURCE_HELPER_FUNCTION_PARSE_FAILED'}
foreach($name in $definitions){
 $found=@($helperAst.FindAll({
  param($node)
  $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
   [string]::Equals($node.Name,$name,[StringComparison]::Ordinal)
 },$true))
 if($found.Count -ne 1){throw ('TBME_TRUSTED_FUNCTION_SOURCE_MISSING_'+$name)}
 . ([ScriptBlock]::Create([string]$found[0].Extent.Text))
}
$bench=Join-Path ([IO.Path]::GetFullPath($env:RUNNER_TEMP)) (
 'tbme-sensor-resource-lease-'+$env:GITHUB_RUN_ID+'-'+$env:GITHUB_RUN_ATTEMPT)
if([IO.Directory]::Exists($bench)){throw 'TBME_RESOURCE_LEASE_FIXTURE_COLLISION'}
[void][IO.Directory]::CreateDirectory($bench)
try{
 $inputPath=Join-Path $bench 'fixture-broker.bin'
 $targetPath=Join-Path $bench 'fixture-broker-copy.bin'
 [IO.File]::WriteAllBytes($inputPath,[Text.Encoding]::UTF8.GetBytes('trusted-source-pinned'))
 $hash=(Get-FileHash -LiteralPath $inputPath -Algorithm SHA256).Hash
 $lease=Open-VerifiedSensorResource $inputPath $hash
 try{
  Copy-VerifiedSensorResource $lease $targetPath
  if((Get-FileHash -LiteralPath $targetPath).Hash -cne $hash){
   throw 'TBME_PINNED_BROKER_STREAM_COPY_MISMATCH'
  }
  $renameDenied=$false
  try{[IO.File]::Move($inputPath,($inputPath+'.moved'))}
  catch [IO.IOException]{$renameDenied=$true}
  catch [UnauthorizedAccessException]{$renameDenied=$true}
  if(-not $renameDenied){throw 'TBME_PINNED_BROKER_RENAME_ALLOWED'}
 }finally{$lease.Dispose()}
 [IO.File]::Move($inputPath,($inputPath+'.moved'))
 $zipPath=Join-Path $bench 'fixture-backend.zip'
 Add-Type -AssemblyName System.IO.Compression
 $disk=[IO.FileStream]::new($zipPath,[IO.FileMode]::Create,
   [IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
 try{
  $archive=[IO.Compression.ZipArchive]::new($disk,[IO.Compression.ZipArchiveMode]::Create,$true)
  try{
   $entry=$archive.CreateEntry('LibreHardwareMonitorLib.dll')
   $content=[Text.Encoding]::UTF8.GetBytes('trusted-lib-bytes')
   $payload=$entry.Open()
   try{$payload.Write($content,0,$content.Length)}finally{$payload.Dispose()}
  }finally{$archive.Dispose()}
 }finally{$disk.Dispose()}
 $trustedZipHash=(Get-FileHash -LiteralPath $zipPath).Hash
 $backend=Open-VerifiedSensorResource $zipPath $trustedZipHash
 $backendDir=Join-Path $bench 'safe-backend'
 [void][IO.Directory]::CreateDirectory($backendDir)
 try{Expand-VerifiedSensorBackend $backend $backendDir}
 finally{$backend.Dispose()}
 if([IO.File]::ReadAllText((Join-Path $backendDir 'LibreHardwareMonitorLib.dll')) -cne 'trusted-lib-bytes'){
  throw 'TBME_PINNED_BACKEND_EXTRACTION_MISMATCH'
 }
 $malicious=Join-Path $bench 'malicious-backend.zip'
 $disk=[IO.FileStream]::new($malicious,[IO.FileMode]::Create,
   [IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
 try{
  $archive=[IO.Compression.ZipArchive]::new($disk,[IO.Compression.ZipArchiveMode]::Create,$true)
  try{
   $entry=$archive.CreateEntry('../escape-marker.bin')
   $payload=$entry.Open()
   try{$payload.WriteByte(42)}finally{$payload.Dispose()}
  }finally{$archive.Dispose()}
 }finally{$disk.Dispose()}
 $evilHash=(Get-FileHash -LiteralPath $malicious).Hash
 $evil=Open-VerifiedSensorResource $malicious $evilHash
 $evilDir=Join-Path $bench 'evil-root'
 [void][IO.Directory]::CreateDirectory($evilDir)
 $refused=$false
 try{
  try{Expand-VerifiedSensorBackend $evil $evilDir}
  catch{
   if($_.Exception.Message -like '*SENSOR_BACKEND_ENTRY_TRAVERSAL_REFUSED*'){$refused=$true}
   else{throw}
  }
 }finally{$evil.Dispose()}
 if(-not $refused -or [IO.File]::Exists((Join-Path $bench 'escape-marker.bin'))){
  throw 'TBME_BACKEND_ARCHIVE_TRAVERSAL_NOT_REFUSED'
 }
}finally{[IO.Directory]::Delete($bench,$true)}
'TBME_PINNED_RESOURCE_RUNTIME_CONTRACT_PASS Cases=3 NO_UAC_OR_OWNER_MUTATION'


# R308/R344 protected rollback custody: live Helper AST functions are executed
# only in a fresh admin-owned disposable GitHub-hosted Windows Temp fixture.
# NEVER modify owner ProgramFiles, active products, tasks, drivers or profiles.
if($raw.Contains('Join-Path $PayloadDir ''_sensor_rollback''') -or
   $compact.Contains('Join-Path $PayloadDir ''_sensor_rollback''') -or
   $raw.Contains('Remove-Item -LiteralPath $LiveJson,$GpuJson,$StorageJson,$SupervisorState') -or
   $compact.Contains('Remove-Item -LiteralPath $LiveJson,$GpuJson,$StorageJson,$SupervisorState')){
 throw 'TBME_ELEVATED_USER_TEMP_OR_PROFILE_DELETE_REINTRODUCED'
}
foreach($required in @(
    'Join-Path ([IO.Path]::GetDirectoryName($BrokerRoot)) ''.tbme-sensor-rollback''',
    'SENSOR_ROLLBACK_EXISTING_PROTECTED_JOURNAL_REFUSED',
    'SENSOR_JOURNAL_UNTRUSTED_WRITE_ACE',
    'SENSOR_ROLLBACK_PROTECTED_SNAPSHOT_CHANGED',
    'Assert-ProtectedSensorRollback',
    'SENSOR_ROLLBACK_RESTORED_TREE_SHA_MISMATCH',
    '$stateTs -ge $script:SensorStartedUtc',
    '$ts -ge $script:SensorStartedUtc'
)){
 if(-not $raw.Contains($required) -or -not $compact.Contains($required)){
  throw ('TBME_PROTECTED_ROLLBACK_SOURCE_OR_PE_MISSING_'+$required)
 }
}
$helperTokens=$null;$helperErrors=$null
$helperAst=[Management.Automation.Language.Parser]::ParseFile(
 $helper,[ref]$helperTokens,[ref]$helperErrors)
if(@($helperErrors).Count){throw 'TBME_PROTECTED_JOURNAL_PARSER_FAILURE'}
foreach($name in @('Assert-SensorBoundaryNoReparse','Assert-SensorJournalTrustedAcl',
                   'Get-ProtectedSensorTreeInventory','New-ProtectedSensorRollback',
                   'Assert-ProtectedSensorRollback','Clear-ProtectedSensorRollback')){
 $nodes=@($helperAst.FindAll({param($n)
   $n -is [Management.Automation.Language.FunctionDefinitionAst] -and
   [string]::Equals($n.Name,$name,[StringComparison]::Ordinal)},$true))
 if($nodes.Count -ne 1){throw ('TBME_PROTECTED_JOURNAL_FUNCTION_NOT_UNIQUE_'+$name)}
 . ([ScriptBlock]::Create([string]$nodes[0].Extent.Text))
}
$testParent=[IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd('\')
$fixture=Join-Path $testParent ('tbme_r308_acl_'+$env:GITHUB_RUN_ID+'_'+$env:GITHUB_RUN_ATTEMPT)
if([IO.Directory]::Exists($fixture) -or
   -not [string]::Equals([IO.Path]::GetDirectoryName($fixture),$testParent,
                         [StringComparison]::OrdinalIgnoreCase)){
 throw 'TBME_PROTECTED_JOURNAL_TEST_OWNERSHIP_INVALID'
}
$admins=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$system=[Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$users=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
$acl=[Security.AccessControl.DirectorySecurity]::new()
$acl.SetOwner($admins)
$acl.SetAccessRuleProtection($true,$false)
foreach($principal in @($admins,$system)){
 [void]$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
  $principal,[Security.AccessControl.FileSystemRights]::FullControl,
  [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit',
  [Security.AccessControl.PropagationFlags]::None,
  [Security.AccessControl.AccessControlType]::Allow))
}
$created=$false
try{
 [void][IO.Directory]::CreateDirectory($fixture,$acl);$created=$true
 $journal=Join-Path $fixture 'protected'
 [void][IO.Directory]::CreateDirectory($journal,$acl)
 Assert-SensorJournalTrustedAcl $journal $true
 $baseInventory=Get-ProtectedSensorTreeInventory $journal $true
 if($baseInventory -cne 'EMPTY_PROTECTED_SNAPSHOT'){
  throw 'TBME_PROTECTED_JOURNAL_EMPTY_ROOT_NOT_IDENTIFIED'
 }
 $leaf=Join-Path $journal 'known-fixture.dat'
 [IO.File]::WriteAllText($leaf,'R308_TEST_NO_OWNER_MUTATION')
 $saved=Get-ProtectedSensorTreeInventory $journal $true
 [IO.File]::WriteAllText($leaf,'R308_TEST_MUTATED_BYTES')
 $changed=Get-ProtectedSensorTreeInventory $journal $true
 if($saved -ceq $changed -or -not $saved.Contains('known-fixture.dat')){
  throw 'TBME_ROLLBACK_PROTECTED_HASH_TAMPER_NOT_DETECTED'
 }
 # ReadAndExecute on an ACL is NOT a Write ACE (prior R344 bug).
 $aclBefore=[IO.Directory]::GetAccessControl($journal)
 [void]$aclBefore.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
  $users,[Security.AccessControl.FileSystemRights]::ReadAndExecute,
  [Security.AccessControl.InheritanceFlags]::None,
  [Security.AccessControl.PropagationFlags]::None,
  [Security.AccessControl.AccessControlType]::Allow))
 [IO.Directory]::SetAccessControl($journal,$aclBefore)
 Assert-SensorJournalTrustedAcl $journal $true
 $aclBefore.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
  $users,[Security.AccessControl.FileSystemRights]::Write,
  [Security.AccessControl.InheritanceFlags]::None,
  [Security.AccessControl.PropagationFlags]::None,
  [Security.AccessControl.AccessControlType]::Allow))
 [IO.Directory]::SetAccessControl($journal,$aclBefore)
 $denied=$false
 try{Assert-SensorJournalTrustedAcl $journal $true}
 catch{
  if($_.Exception.Message -eq 'SENSOR_JOURNAL_UNTRUSTED_WRITE_ACE'){$denied=$true}
  else{throw}
 }
 if(-not $denied){throw 'TBME_UNTRUSTED_WRITER_ACE_ACCEPTED'}
 'TBME_PROTECTED_ROLLBACK_ACL_SHA_AND_UNTRUSTED_WRITER_NEGATIVES_PASS Cases=4'
}finally{
 if($created){
  # Cleanup only this unique, direct-child, test-owned fixture; no other root.
  [IO.Directory]::Delete($fixture,$true)
  if([IO.Directory]::Exists($fixture)){throw 'TBME_ROLLBACK_FIXTURE_CLEANUP_FAILED'}
 }
}


# R308 follow-up: execute the actual protected ProgramFiles journal *constructor*
# and cleanup on a disposable GH-hosted runner, with zero product installation.
# Never run on owner PC; refuse any pre-existing program/product/task state.
if($env:GITHUB_REPOSITORY -cne 'TandemVector-Labs/TaskbarMonitorEnhanced' -or
   $env:GITHUB_REF -cnotmatch '^refs/pull/19/merge$' -or
   $env:GITHUB_HEAD_REF -cne 'qa/sensor-installer-source-combined' -or
   $env:GITHUB_SHA -cne (git -C $repo rev-parse HEAD).Trim() -or
   $env:COMPUTERNAME -match '(?i)EMAD-PC|ALIEMAD|SAEID|LAPTOP'){
 throw 'TBME_R308_NATIVE_PROTECTED_JOURNAL_DISPOSABLE_PR19_ONLY'
}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=[Security.Principal.WindowsPrincipal]::new($identity)
if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){
 throw 'TBME_R308_HOSTED_ADMIN_TOKEN_REQUIRED_NO_UAC_BYPASS'
}
$pf=[Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
$realProduct=Join-Path $pf 'TaskbarMonitorEnhanced'
$RollbackRoot=Join-Path $realProduct '.tbme-sensor-rollback'
$script:RollbackCreated=$false
$script:RollbackInventory=''
$task=Get-ScheduledTask -TaskName 'TaskbarMonitorEnhanced Sensor Broker' -ErrorAction SilentlyContinue
if(Test-Path -LiteralPath $realProduct -PathType Any){
 throw 'TBME_R308_REAL_PROGRAMFILES_PRODUCT_ALREADY_EXISTS_REFUSED'
}
if($task -or @((Get-Process TaskbarMonitorSensorBroker,TaskbarMonitorSensorSupervisor,TaskbarMonitorEnhanced -ErrorAction SilentlyContinue)).Count){
 throw 'TBME_R308_SENSOR_PROCESS_OR_TASK_ALREADY_EXISTS_REFUSED'
}
$made=$false;$cleared=$false
try{
 New-ProtectedSensorRollback
 $made=$true
 Assert-SensorJournalTrustedAcl $RollbackRoot $true
 $script:RollbackInventory=Get-ProtectedSensorTreeInventory $RollbackRoot $true
 if($script:RollbackInventory -cne 'EMPTY_PROTECTED_SNAPSHOT'){
  throw 'TBME_R308_PROTECTED_JOURNAL_FRESH_NONEMPTY'
 }
 $blocked=$false
 try{New-ProtectedSensorRollback}
 catch{
  if($_.Exception.Message -eq 'SENSOR_ROLLBACK_EXISTING_PROTECTED_JOURNAL_REFUSED'){
   $blocked=$true
  }else{throw}
 }
 if(-not $blocked){throw 'TBME_R308_STALE_JOURNAL_OVERWRITE_ACCEPTED'}
 Clear-ProtectedSensorRollback
 $cleared=$true
 if([IO.Directory]::Exists($RollbackRoot)){
  throw 'TBME_R308_PROTECTED_JOURNAL_NOT_REMOVED'
 }
 # Parent was absent at preflight and is this test's only created parent.
 [IO.Directory]::Delete($realProduct,$false)
 if(Test-Path -LiteralPath $realProduct){
  throw 'TBME_R308_PRODUCT_TEST_PARENT_CLEANUP_FAILED'
 }
 'TBME_REAL_PROGRAMFILES_PROTECTED_JOURNAL_CREATE_STALE_REFUSE_CLEANUP=PASS'
}catch{
 Write-Warning ('TBME_R308_FAILURE_IN_DISPOSABLE_HOSTED_WINDOWS;'+$_.Exception.Message)
 throw
}finally{
 if($made -and -not $cleared){
  Write-Warning 'TBME_R308_PROTECTED_DIAGNOSTIC_JOURNAL_RETAINED_ON_DISPOSABLE_RUNNER_ONLY'
 }
}
