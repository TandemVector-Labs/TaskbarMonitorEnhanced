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
