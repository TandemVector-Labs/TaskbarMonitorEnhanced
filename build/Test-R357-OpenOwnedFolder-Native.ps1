[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Executable)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if($PSVersionTable.PSEdition -ne 'Desktop'){
    throw 'R357_REQUIRES_WINDOWS_POWERSHELL_NET48'
}
if($env:GITHUB_ACTIONS -cne 'true' -or
   $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
   $env:RUNNER_OS -cne 'Windows' -or
   [string]::IsNullOrWhiteSpace($env:GITHUB_REPOSITORY) -or
   [string]::IsNullOrWhiteSpace($env:GITHUB_SHA) -or
   (git rev-parse HEAD).Trim() -cne $env:GITHUB_SHA){
    throw 'R357_REQUIRES_EXACT_GITHUB_HOSTED_WINDOWS_SOURCE'
}
if(!(Test-Path -LiteralPath $Executable -PathType Leaf)){
    throw 'R357_APP_EXE_MISSING'
}
$assembly=[Reflection.Assembly]::LoadFrom((Resolve-Path -LiteralPath $Executable).Path)
$type=$assembly.GetType('TaskbarMonitorEnhanced.WindowsShellCommands',$true)
$flags=[Reflection.BindingFlags]'Static,NonPublic'
$build=$type.GetMethod('ResolveOwnedDirectory',$flags)
if($null -eq $build){throw 'R357_BUILDER_MISSING'}
function Invoke-BuildAt($trusted,$candidate){
    $inputs=New-Object 'object[]' 2
    $inputs[0]=$trusted.PSObject.BaseObject
    $inputs[1]=if($null -eq $candidate){$null}else{$candidate.PSObject.BaseObject}
    return $build.Invoke($null,$inputs)
}
function Invoke-Build($candidate){return Invoke-BuildAt $root $candidate}
function Reject-Reparse($testName,$trusted,$candidate){
    $rejected=$false
    try{$null=Invoke-BuildAt $trusted $candidate}
    catch {
        $cause=$_.Exception
        while($null -ne $cause.InnerException){$cause=$cause.InnerException}
        if($cause -is [UnauthorizedAccessException]){$rejected=$true}
        else{throw}
    }
    if(!$rejected){throw ('R357_REPARSE_CASE_ACCEPTED='+$testName)}
}
$root=Join-Path $env:TEMP ('tvl_r357_test_'+[guid]::NewGuid().ToString('N'))
$logs=Join-Path $root 'Logs'
$outside=Join-Path $env:TEMP ('tvl_r357_out_'+[guid]::NewGuid().ToString('N'))
try{
    [IO.Directory]::CreateDirectory($logs)|Out-Null
    [IO.Directory]::CreateDirectory($outside)|Out-Null
    $cases=0
    foreach($folder in @($root,$logs)){
        $resolved=Invoke-Build $folder
        $canonical=[IO.Path]::GetFullPath($folder).TrimEnd([char]'\',[char]'/')
        if(![string]::Equals($resolved,$canonical,[StringComparison]::OrdinalIgnoreCase)){
            throw ('R357_ACCEPTED_CASE_NOT_CANONICAL expected='+$canonical+' got='+$resolved)
        }
        $cases++
    }
    $file=Join-Path $root 'cmd.exe'
    [IO.File]::WriteAllText($file,'not executable')
    $invalid=@(
        $null,'',
        $outside,(Join-Path $root '..\outside'),(Join-Path $logs 'child'),
        (Join-Path $root 'Logs&calc'),$file,
        'cmd.exe','..\Logs','\\server\share\folder','\\?\C:\Temp',
        (Join-Path $root '..\..\Windows'),($root + ';calc')
    )
    foreach($candidate in $invalid){
        if($candidate -ceq $root -or $candidate -ceq $logs){throw 'TEST_VECTOR_CONTAINS_APPROVED_FOLDER'}
        $rejected=$false
        try{$null=Invoke-Build $candidate}
        catch {
            $cause=$_.Exception
            while($null -ne $cause.InnerException){$cause=$cause.InnerException}
            if($cause -is [ArgumentException] -or
               $cause -is [UnauthorizedAccessException] -or
               $cause -is [DirectoryNotFoundException]){
                $rejected=$true
            }else{throw}
        }
        if(!$rejected){throw ('R357_UNSAFE_CASE_ACCEPTED='+$candidate)}
        $cases++
    }
    # Exercise real NTFS junctions inside disposable per-test directories.
    # The old string-only validator accepted these redirects.
    $rootJunction=Join-Path $outside 'RootJunction'
    $testRoot=Join-Path $outside 'AnotherRoot'
    $logsJunction=Join-Path $testRoot 'Logs'
    [IO.Directory]::CreateDirectory($testRoot)|Out-Null
    try{
        New-Item -ItemType Junction -Path $rootJunction -Target $root|Out-Null
        if(([IO.File]::GetAttributes($rootJunction) -band [IO.FileAttributes]::ReparsePoint) -eq 0){
            throw 'R357_ROOT_JUNCTION_FIXTURE_INVALID'
        }
        Reject-Reparse 'ROOT_JUNCTION' $rootJunction $rootJunction
        $cases++
        New-Item -ItemType Junction -Path $logsJunction -Target $root|Out-Null
        if(([IO.File]::GetAttributes($logsJunction) -band [IO.FileAttributes]::ReparsePoint) -eq 0){
            throw 'R357_LOGS_JUNCTION_FIXTURE_INVALID'
        }
        Reject-Reparse 'LOGS_JUNCTION' $testRoot $logsJunction
        $cases++
    }finally{
        # Never recursively remove a junction: remove the link itself first.
        foreach($link in @($logsJunction,$rootJunction)){
            if(Test-Path -LiteralPath $link){
                if(([IO.File]::GetAttributes($link) -band [IO.FileAttributes]::ReparsePoint) -eq 0){
                    throw ('R357_NON_JUNCTION_AT_CLEANUP='+$link)
                }
                [IO.Directory]::Delete($link)
            }
        }
    }
    # The literal Root/Logs attributes can be clean despite an ancestor
    # junction. Exercise both accepted-folder choices through that parent.
    $realParent=Join-Path $outside 'RealParent'
    $ownedApp=Join-Path $realParent 'OwnedApp'
    [IO.Directory]::CreateDirectory((Join-Path $ownedApp 'Logs'))|Out-Null
    $ancestorLink=Join-Path $outside 'LinkedParent'
    try{
        New-Item -ItemType Junction -Path $ancestorLink -Target $realParent|Out-Null
        if(([IO.File]::GetAttributes($ancestorLink) -band [IO.FileAttributes]::ReparsePoint) -eq 0){
            throw 'R357_ANCESTOR_JUNCTION_FIXTURE_INVALID'
        }
        $linkedRoot=Join-Path $ancestorLink 'OwnedApp'
        $linkedLogs=Join-Path $linkedRoot 'Logs'
        if(([IO.File]::GetAttributes($linkedRoot) -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
           ([IO.File]::GetAttributes($linkedLogs) -band [IO.FileAttributes]::ReparsePoint) -ne 0){
            throw 'R357_ANCESTOR_REGRESSION_FIXTURE_NOT_DISTINGUISHING'
        }
        Reject-Reparse 'ANCESTOR_ROOT_JUNCTION' $linkedRoot $linkedRoot
        $cases++
        Reject-Reparse 'ANCESTOR_LOGS_JUNCTION' $linkedRoot $linkedLogs
        $cases++
    }finally{
        if(Test-Path -LiteralPath $ancestorLink){
            if(([IO.File]::GetAttributes($ancestorLink) -band [IO.FileAttributes]::ReparsePoint) -eq 0){
                throw 'R357_NON_JUNCTION_AT_ANCESTOR_CLEANUP'
            }
            [IO.Directory]::Delete($ancestorLink)
        }
    }
    'R357_FOLDER_COM_EXPLORE_NO_COMMAND_LINE_PASS Cases='+$cases
}finally{
    Remove-Item -LiteralPath $root,$outside -Recurse -Force -ErrorAction SilentlyContinue
}