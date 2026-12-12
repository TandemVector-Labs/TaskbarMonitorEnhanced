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
$write='New-Item -ItemType Directory -Force -Path $LogsRoot'
$idx=$raw.IndexOf($entry,[StringComparison]::Ordinal)
$at=$raw.IndexOf($write,[StringComparison]::Ordinal)
if($idx -lt 0 -or $at -lt 0 -or $idx -ge $at){
 throw 'TBME_PRIVILEGED_BOUNDARY_NOT_BEFORE_FIRST_WRITE'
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
$compactEntry=$compact.IndexOf($entry,[StringComparison]::Ordinal)
$compactWrite=$compact.IndexOf($write,[StringComparison]::Ordinal)
if($compactWrite -lt 0 -or $compactEntry -ge $compactWrite){
 throw 'TBME_COMPACTED_PREWRITE_BOUNDARY_ORDER_INVALID'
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
if($body.Contains($hostileUser) -or
   -not $body.Contains("FromBase64String('"+$hostileB64+"')")){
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

