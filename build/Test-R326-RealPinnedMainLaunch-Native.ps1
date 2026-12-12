[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
# Non-elevated, isolated real-CreateProcess witness for the exact production
# R321/R326 Main process builder. Execute only a Microsoft-signed harmless
# Windows console utility renamed to the expected product filename.
# Never run the real product, install a driver, invoke UAC or touch owner data.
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
 throw 'R326_ACTUAL_PROCESS_DISPOSABLE_GITHUB_PR19_ONLY'
}
$source=Join-Path ([Environment]::SystemDirectory) 'whoami.exe'
$setup=Join-Path $repo 'build\_out\Setup\TaskbarMonitorEnhanced_Setup_1.7.2.exe'
if(-not [IO.File]::Exists($source) -or -not [IO.File]::Exists($setup)){
 throw 'R326_SIGNED_WINDOWS_EXECUTABLE_OR_EXACT_SETUP_MISSING'
}
$auth=Get-AuthenticodeSignature -LiteralPath $source
if($auth.Status -ne [Management.Automation.SignatureStatus]::Valid){
 throw 'R326_WINDOWS_SYSTEM_WITNESS_NOT_SIGNED'
}
$root=[IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd('\')
$fixture=Join-Path $root ('tbme_r326_launch_'+$env:GITHUB_RUN_ID+'_'+$env:GITHUB_RUN_ATTEMPT)
if([IO.Directory]::Exists($fixture) -or [IO.File]::Exists($fixture) -or
   -not [string]::Equals([IO.Path]::GetDirectoryName($fixture),$root,
                         [StringComparison]::OrdinalIgnoreCase)){
 throw 'R326_TEST_FIXTURE_PREEXISTING_OR_WRONG_ROOT'
}
$flags=[Reflection.BindingFlags]'Static,NonPublic'
$assembly=[Reflection.Assembly]::LoadFile([IO.Path]::GetFullPath($setup))
$type=$assembly.GetType('SetupProgram',$true)
$pinAnc=$type.GetMethod('PinMainLaunchAncestors',$flags,$null,
 [Type[]]@([string]),$null)
$openPin=$type.GetMethod('OpenPinnedVerifiedMainForLaunch',$flags,$null,
 [Type[]]@([string],[string],[string]),$null)
$build=$type.GetMethod('BuildPinnedMainProcessInfo',$flags,$null,
 [Type[]]@([IO.FileStream],[string]),$null)
if($null -eq $pinAnc -or $null -eq $openPin -or $null -eq $build){
 throw 'R326_PRODUCT_PRODUCTION_LAUNCH_PRIMITIVES_MISSING'
}
$created=$false
$pin=$null;$leaf=$null;$child=$null
try{
 [void][IO.Directory]::CreateDirectory($fixture)
 $created=$true
 $exe=Join-Path $fixture 'TaskbarMonitorEnhanced.exe'
 [IO.File]::Copy($source,$exe,$false)
 if((Get-AuthenticodeSignature -LiteralPath $exe).Status -ne
    [Management.Automation.SignatureStatus]::Valid){
  throw 'R326_STAGED_OS_PE_SIGNATURE_INVALID'
 }
 $expected=(Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
 if($expected -cnotmatch '^[0-9A-F]{64}$'){
  throw 'R326_TEST_PE_SHA_MISSING'
 }
 $pin=[IDisposable]$pinAnc.Invoke($null,[object[]]@([string]$exe))
 $leaf=[IO.FileStream]$openPin.Invoke($null,[object[]]@(
  [string]$exe,[string]$fixture,[string]$expected))
 if($null -eq $leaf -or -not $leaf.CanRead){
  throw 'R326_PRODUCT_PINNED_PE_NOT_OPEN'
 }
 $psi=[Diagnostics.ProcessStartInfo]$build.Invoke($null,[object[]]@(
  [IO.FileStream]$leaf,[string]$fixture))
 if($psi.FileName -cne $exe -or $psi.Arguments -cne '' -or
    $psi.UseShellExecute -or $psi.ErrorDialog){
  throw 'R326_PRODUCT_CREATEPROCESS_IDENTITY_CONTRACT_FAILED'
 }
 # Only local fixture changes; never invoke the real TaskbarMonitorEnhanced.
 $psi.RedirectStandardOutput=$true
 $psi.CreateNoWindow=$true
 $child=[Diagnostics.Process]::Start($psi)
 if($null -eq $child){throw 'R326_ACTUAL_CREATEPROCESS_FAILED'}
 if(-not $child.WaitForExit(10000)){
  throw 'R326_ACTUAL_CREATEPROCESS_TIMEOUT'
 }
 if($child.ExitCode -ne 0){throw 'R326_ACTUAL_CREATEPROCESS_NONZERO_EXIT'}
 # Do not log the runner identity; assert only that the signed binary ran.
 $identity=$child.StandardOutput.ReadToEnd()
 if([string]::IsNullOrWhiteSpace($identity)){
  throw 'R326_ACTUAL_SIGNED_SYSTEM_BINARY_NO_OUTPUT'
 }
 $child.Dispose();$child=$null
 if((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -cne $expected){
  throw 'R326_PINNED_BINARY_CHANGED_DURING_CREATEPROCESS'
 }
 'R326_REAL_PINNED_CREATEPROCESS_SIGNED_SYSTEM_PE=PASS'
}finally{
 if($child){
  if(-not $child.HasExited){try{$child.Kill();$child.WaitForExit(2000)|Out-Null}catch{}}
  $child.Dispose()
 }
 if($leaf){$leaf.Dispose()}
 if($pin){$pin.Dispose()}
 if($created){
  # Fixture was proven absent and a direct RUNNER_TEMP child before creation.
  [IO.Directory]::Delete($fixture,$true)
  if([IO.Directory]::Exists($fixture)){throw 'R326_FIXTURE_CLEANUP_FAILED'}
 }
}
