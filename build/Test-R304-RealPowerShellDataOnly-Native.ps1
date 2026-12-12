[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
# R304/R305: actual safe non-elevated Windows PowerShell child launch using
# the immutable production PE Helper bootstrap, never an owner UAC request.
# Probes hostile USER DATA and rejects any PowerShell syntax execution.
# No real installation, driver, scheduler, ProgramFiles or owner profile writes.
$repo=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if($PSVersionTable.PSEdition -cne 'Desktop' -or
   $env:GITHUB_ACTIONS -cne 'true' -or
   $env:GITHUB_EVENT_NAME -cne 'pull_request' -or
   $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
   $env:RUNNER_OS -cne 'Windows' -or
   $env:GITHUB_REPOSITORY -cne 'TandemVector-Labs/TaskbarMonitorEnhanced' -or
   $env:GITHUB_REF -cne 'refs/pull/19/merge' -or
   $env:GITHUB_HEAD_REF -cne 'qa/sensor-installer-source-combined' -or
   $env:GITHUB_BASE_REF -cne 'main' -or
   $env:GITHUB_RUN_ID -cnotmatch '^[0-9]{5,20}$' -or
   $env:GITHUB_SHA -cnotmatch '^[0-9a-f]{40}$' -or
   (git -C $repo rev-parse HEAD).Trim() -cne $env:GITHUB_SHA -or
   $env:COMPUTERNAME -match '(?i)EMAD-PC|ALIEMAD|SAEID|LAPTOP'){
 throw 'R304_REAL_POWERSHELL_CHILD_DISPOSABLE_PR19_ONLY'
}
$setup=Join-Path $repo 'build\_out\Setup\TaskbarMonitorEnhanced_Setup_1.7.2.exe'
$osPS=Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
if(-not [IO.File]::Exists($setup) -or -not [IO.File]::Exists($osPS)){
 throw 'R304_PE_OR_OS_POWERSHELL_NOT_PINNED'
}
$asm=[Reflection.Assembly]::LoadFile([IO.Path]::GetFullPath($setup))
$type=$asm.GetType('SetupProgram',$true)
$flags=[Reflection.BindingFlags]'Static,NonPublic'
$builder=$type.GetMethod('BuildElevatedHelperCommand',$flags,$null,
 [Type[]]@([string],[string],[string],[string]),$null)
if($null -eq $builder){throw 'R304_PRODUCTION_COMMAND_BUILDER_MISSING'}
$root=[IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd('\')
$fixture=Join-Path $root ('tbme_r304_command_'+$env:GITHUB_RUN_ID+'_'+$env:GITHUB_RUN_ATTEMPT)
if([IO.Directory]::Exists($fixture) -or [IO.File]::Exists($fixture) -or
   -not [string]::Equals([IO.Path]::GetDirectoryName($fixture),$root,
                         [StringComparison]::OrdinalIgnoreCase)){
 throw 'R304_TEST_FIXTURE_COLLISION'
}
$created=$false
try{
 [void][IO.Directory]::CreateDirectory($fixture)
 $created=$true
 $fakePayload=Join-Path $fixture ('tbme_uninstall_'+[Guid]::NewGuid().ToString('N'))
 $fakeApp=Join-Path $fixture 'not-installed'
 $marker=Join-Path $fixture 'INJECTION_MARKER.txt'
 foreach($size in @(0,3072)){
  # The only possible damage if injected is a marker inside this fixture.
  # A forged shell command must never be interpreted as source code.
  $hostile="NoSuchUser'; [IO.File]::WriteAllText('"+$marker+"','BAD'); #"+('X'*$size)
  $args=[string]$builder.Invoke($null,[object[]]@(
   [string]'Uninstall',[string]$fakePayload,[string]$fakeApp,[string]$hostile))
  $encodedPrefix='-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand '
  $rawPrefix='-NoProfile -NonInteractive -WindowStyle Hidden -Command '
  if($args.Length -gt 32080 -or $args.Contains($hostile) -or
     ($args.StartsWith($encodedPrefix,[StringComparison]::Ordinal) -eq
      $args.StartsWith($rawPrefix,[StringComparison]::Ordinal))){
   throw 'R304_POWERSHELL_HOSTILE_TEXT_NOT_OPAQUE_TRANSPORT'
  }
  $psi=[Diagnostics.ProcessStartInfo]::new()
  $psi.FileName=$osPS
  $psi.Arguments=$args
  $psi.UseShellExecute=$false
  $psi.CreateNoWindow=$true
  $psi.RedirectStandardError=$true
  $psi.RedirectStandardOutput=$true
  $child=$null
  try{
   $child=[Diagnostics.Process]::Start($psi)
   if($null -eq $child){throw 'R304_NON_ELEVATED_CHILD_NOT_CREATED'}
   if(-not $child.WaitForExit(15000)){throw 'R304_CHILD_TIMEOUT'}
   # The trusted Helper must reject this fictitious SID at its first boundary.
   $err=$child.StandardError.ReadToEnd()
   $stdout=$child.StandardOutput.ReadToEnd()
   if($child.ExitCode -eq 0 -or
      ($err -notmatch 'SENSOR_BOUNDARY_USER_ID_UNRESOLVABLE' -and
       $err -notmatch 'SENSOR_BOUNDARY_USER_PROFILE_NOT_INTERACTIVE') -or
      [IO.File]::Exists($marker) -or
      $stdout.Contains('INJECTION_MARKER.txt')){
    throw 'R304_DATA_ARGUMENT_ENTERED_INTERPRETER_OR_MISSED_BOUNDARY'
   }
  }finally{
   if($child){
    if(-not $child.HasExited){try{$child.Kill();$child.WaitForExit(2000)|Out-Null}catch{}}
    $child.Dispose()
   }
  }
 }
 'R304_REAL_OS_POWERSHELL_HOSTILE_DATA_ONLY_NO_UAC=PASS Cases=2'
}finally{
 if($created){
  [IO.Directory]::Delete($fixture,$true)
  if([IO.Directory]::Exists($fixture)){throw 'R304_FIXTURE_CLEANUP_FAILED'}
 }
}
