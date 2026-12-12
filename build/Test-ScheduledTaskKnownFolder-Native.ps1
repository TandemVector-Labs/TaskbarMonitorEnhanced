[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Executable)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
# Only disposable GitHub-hosted Windows runners may run this contract.
if($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
   $env:RUNNER_OS -cne 'Windows' -or [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP) -or
   $env:COMPUTERNAME -match '(?i)EMAD-PC'){
    throw 'ONLY_GITHUB_HOSTED_WINDOWS_TASKSPEC_TEST'
}
$assemblyPath=(Resolve-Path -LiteralPath $Executable).Path
$assembly=[Reflection.Assembly]::LoadFrom($assemblyPath)
$type=$assembly.GetType('TaskbarMonitorEnhanced.SensorSupervisorSelfHeal',$true)
$method=$type.GetMethod('BuildTrustedTaskRunStartInfo',[Reflection.BindingFlags]'Static,NonPublic')
if($null -eq $method){throw 'TRUSTED_TASK_LAUNCH_FACTORY_MISSING'}
$system=[Environment]::GetFolderPath([Environment+SpecialFolder]::System)
if([string]::IsNullOrWhiteSpace($system) -or ![IO.Path]::IsPathRooted($system)){
    throw 'HOST_KNOWNFOLDER_UNAVAILABLE'
}
$expected=Join-Path $system 'schtasks.exe'
$cases=0
$fixture=Join-Path $env:RUNNER_TEMP ('tbme-path-poison-'+[Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($fixture)|Out-Null
$originalPath=$env:PATH
try {
    $hostile=Join-Path $fixture 'schtasks.exe'
    [IO.File]::WriteAllText($hostile,'DO_NOT_EXECUTE')
    $env:PATH=$fixture+[IO.Path]::PathSeparator+$originalPath

    $script:ObservedPath=$null
    $allow=[System.Func[string,bool]]{
        param([string]$path)
        $script:ObservedPath=$path
        return $true
    }
    $arg=New-Object 'object[]' 1
    $arg[0]=$allow
    $spec=$method.Invoke($null,$arg)
    if($null -eq $spec -or $script:ObservedPath -cne $expected -or
       ![string]::Equals($spec.FileName,$expected,[StringComparison]::OrdinalIgnoreCase) -or
       ![IO.Path]::IsPathRooted($spec.FileName) -or
       ![string]::Equals($spec.WorkingDirectory,'',[StringComparison]::Ordinal) -or
       $spec.Arguments -cne '/Run /TN "TaskbarMonitorEnhanced Sensor Broker"' -or
       $spec.UseShellExecute -or !$spec.CreateNoWindow -or
       !$spec.RedirectStandardOutput -or !$spec.RedirectStandardError){
        throw 'TRUSTED_TASK_START_SPEC_CHANGED'
    }
    $cases++

    $script:ProbeCount=0
    $deny=[System.Func[string,bool]]{
        param([string]$path)
        $script:ProbeCount++
        return $false
    }
    $arg[0]=$deny
    $refused=$false
    try{$null=$method.Invoke($null,$arg)}
    catch [Reflection.TargetInvocationException] {
        $refused=$_.Exception.InnerException -is [IO.FileNotFoundException]
    }
    if(!$refused -or $script:ProbeCount -ne 1){
        throw 'MISSING_TRUSTED_EXE_FELL_BACK_TO_PATH'
    }
    $cases++

    $arg[0]=$null
    $nullRefused=$false
    try{$null=$method.Invoke($null,$arg)}
    catch [Reflection.TargetInvocationException] {
        $nullRefused=$_.Exception.InnerException -is [ArgumentNullException]
    }
    if(!$nullRefused){throw 'NULL_FILE_PROBE_WAS_ADMITTED'}
    $cases++

    if([IO.File]::ReadAllText($hostile) -cne 'DO_NOT_EXECUTE'){
        throw 'PATH_POISON_WAS_TOUCHED'
    }
    $cases++
    "TBME_SCHTASKS_KNOWNFOLDER_PASS $cases/$cases (no task/process/installer launched)"
}
finally {
    $env:PATH=$originalPath
    if([IO.Directory]::Exists($fixture)){[IO.Directory]::Delete($fixture,$true)}
}
