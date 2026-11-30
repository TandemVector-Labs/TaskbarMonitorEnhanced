[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Executable)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if($PSVersionTable.PSEdition -ne 'Desktop'){
    throw 'R357_REQUIRES_WINDOWS_POWERSHELL_NET48'
}
if(!(Test-Path -LiteralPath $Executable -PathType Leaf)){
    throw 'R357_APP_EXE_MISSING'
}
$assembly=[Reflection.Assembly]::LoadFrom((Resolve-Path -LiteralPath $Executable).Path)
$type=$assembly.GetType('TaskbarMonitorEnhanced.OwnedFolderLauncher',$true)
$flags=[Reflection.BindingFlags]'Static,NonPublic'
$build=$type.GetMethod('ResolveOwnedDirectory',$flags)
if($null -eq $build){throw 'R357_BUILDER_MISSING'}
if($null -eq [Type]::GetTypeFromProgID('Shell.Application',$false)){throw 'R357_SHELL_COM_UNAVAILABLE'}
function Invoke-Build($candidate){
    $inputs=New-Object 'object[]' 2
    $inputs[0]=$root.PSObject.BaseObject
    $inputs[1]=if($null -eq $candidate){$null}else{$candidate.PSObject.BaseObject}
    return $build.Invoke($null,$inputs)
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
    'R357_FOLDER_COM_EXPLORE_NO_COMMAND_LINE_PASS Cases='+$cases
}finally{
    Remove-Item -LiteralPath $root,$outside -Recurse -Force -ErrorAction SilentlyContinue
}