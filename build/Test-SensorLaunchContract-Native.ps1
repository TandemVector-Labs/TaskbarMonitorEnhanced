[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Executable)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if($PSVersionTable.PSEdition -ne 'Desktop'){throw 'NET48_DESKTOP_REQUIRED'}
$assembly=[Reflection.Assembly]::LoadFrom((Resolve-Path -LiteralPath $Executable).Path)
$type=$assembly.GetType('TaskbarMonitorSensorSupervisor',$true)
$flags=[Reflection.BindingFlags]'Static,NonPublic'
$parse=$type.GetMethod('ParseArgs',$flags)
$build=$type.GetMethod('BuildBrokerStartInfo',$flags)
if(!$parse -or !$build){throw 'LAUNCH_CONTRACT_MISSING'}
function Parse([string[]]$vector){
    $p=New-Object 'object[]' 1
    $p[0]=$vector
    return [bool]$parse.Invoke($null,$p)
}
function Build([string]$mode){
    $p=New-Object 'object[]' 1
    $p[0]=$mode
    return $build.Invoke($null,$p)
}
function Expect-BuildRejected([string]$mode){
    $rejected=$false
    try{$null=Build $mode}
    catch {
        $cause=$_.Exception
        while($cause.InnerException){$cause=$cause.InnerException}
        if($cause -is [ArgumentException] -or $cause -is [InvalidOperationException]){$rejected=$true}
        else{throw}
    }
    if(!$rejected){throw 'UNADMITTED_LAUNCH_SPEC_ACCEPTED'}
}
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class TbmeArgvFixture
{
    [DllImport("shell32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern IntPtr CommandLineToArgvW(string commandLine,out int argc);
    [DllImport("kernel32.dll")]
    static extern IntPtr LocalFree(IntPtr hMem);
    public static string[] Parse(string line)
    {
        int count;
        IntPtr p=CommandLineToArgvW(line,out count);
        if(p==IntPtr.Zero)throw new InvalidOperationException("argv parser failed");
        try {
            string[] result=new string[count];
            for(int i=0;i<count;i++)
                result[i]=Marshal.PtrToStringUni(Marshal.ReadIntPtr(p,i*IntPtr.Size));
            return result;
        } finally { LocalFree(p); }
    }
}
'@
$pf=[Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
$la=[Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
$broker=[IO.Path]::GetFullPath((Join-Path $pf 'TaskbarMonitorEnhanced\SensorBroker\TaskbarMonitorSensorBroker.exe'))
$root=[IO.Path]::GetFullPath((Join-Path $la 'TaskbarMonitorEnhanced'))
$cpu=Join-Path $root 'cpu_temp_broker.json'
$good=[string[]]@('--broker',$broker,'--output',$cpu)
$cases=0
foreach($fixture in @(
    @{vector=$good},
    @{vector=[string[]]@('--output',$cpu,'--broker',$broker)},
    @{vector=[string[]]@('--BROKER',$broker.ToUpperInvariant(),'--OUTPUT',$cpu.ToUpperInvariant())}
)){
    if(!(Parse $fixture.vector)){throw 'INSTALLED_CONTRACT_REJECTED'}
    $cases++
    foreach($row in @(
        @{mode='--run-cpu';leaf='cpu_temp_broker.json'},
        @{mode='--run-gpu';leaf='gpu_temp_broker.json'},
        @{mode='--once-storage';leaf='storage_temp_broker.json'}
    )){
        $psi=Build $row.mode
        if($psi.FileName -cne $broker -or $psi.UseShellExecute -or !$psi.CreateNoWindow){throw 'UNEXPECTED_PROCESS_SPEC'}
        $parsed=[TbmeArgvFixture]::Parse('fixture.exe '+$psi.Arguments)
        if($parsed.Length -ne 3 -or $parsed[1] -cne $row.mode -or $parsed[2] -cne (Join-Path $root $row.leaf)){throw 'ARGUMENT_ROUNDTRIP_FAILED'}
        $cases++
    }
}
Expect-BuildRejected '--unsupported-mode'
$cases++
$neg=@(
    @{name='alternate-broker';vector=[string[]]@('--broker',(Join-Path $pf 'fixture.exe'),'--output',$cpu)},
    @{name='relative-broker';vector=[string[]]@('--broker','fixture.exe','--output',$cpu)},
    @{name='alternate-output';vector=[string[]]@('--broker',$broker,'--output',(Join-Path $root 'fixture.json'))},
    @{name='relative-output';vector=[string[]]@('--broker',$broker,'--output','cpu_temp_broker.json')},
    @{name='duplicate';vector=[string[]]@('--broker',$broker,'--broker',$broker)},
    @{name='unknown';vector=[string[]]@('--broker',$broker,'--unknown',$cpu)},
    @{name='missing';vector=[string[]]@('--broker',$broker)},
    @{name='extra';vector=[string[]]@('--broker',$broker,'--output',$cpu,'--fixture','value')},
    @{name='empty';vector=[string[]]@('--broker','','--output',$cpu)},
    @{name='quoted';vector=[string[]]@('--broker',$broker,'--output',('"'+$cpu+'"'))},
    @{name='control';vector=[string[]]@('--broker',$broker,'--output',($cpu+[char]10))},
    @{name='trailing-separator';vector=[string[]]@('--broker',$broker,'--output',($cpu+'\'))}
)
foreach($fixture in $neg){
    if(!(Parse $good)){throw 'FIXTURE_PRECONDITION_FAILED'}
    if(Parse $fixture.vector){throw ('UNEXPECTED_ARGUMENT_ADMITTED='+$fixture.name)}
    Expect-BuildRejected '--run-cpu'
    $cases++
}
"TBME_SENSOR_LAUNCH_CONTRACT_PASS Cases=$cases"
