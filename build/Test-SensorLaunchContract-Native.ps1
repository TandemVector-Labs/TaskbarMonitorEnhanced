[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$SupervisorExecutable,
    [Parameter(Mandatory=$true)][string]$BrokerExecutable
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if($PSVersionTable.PSEdition -ne 'Desktop'){throw 'NET48_DESKTOP_REQUIRED'}
$supervisorPath=(Resolve-Path -LiteralPath $SupervisorExecutable).Path
$brokerPath=(Resolve-Path -LiteralPath $BrokerExecutable).Path
if(![string]::Equals([IO.Path]::GetDirectoryName($supervisorPath),[IO.Path]::GetDirectoryName($brokerPath),[StringComparison]::OrdinalIgnoreCase)){
    throw 'SUPERVISOR_BROKER_PACKAGE_LAYOUT_MISMATCH'
}
$lhmPath=Join-Path $PSScriptRoot '_deps\LHM\LibreHardwareMonitorLib.dll'
if(Test-Path -LiteralPath $lhmPath){[Reflection.Assembly]::LoadFrom($lhmPath)|Out-Null}
$supervisorAssembly=[Reflection.Assembly]::LoadFrom($supervisorPath)
$brokerAssembly=[Reflection.Assembly]::LoadFrom($brokerPath)
$supervisorType=$supervisorAssembly.GetType('TaskbarMonitorSensorSupervisor',$true)
$brokerType=$brokerAssembly.GetType('TaskbarMonitorSensorBroker.Program',$true)
$flags=[Reflection.BindingFlags]'Static,NonPublic'
$parseSupervisor=$supervisorType.GetMethod('ParseArgs',$flags)
$buildSupervisor=$supervisorType.GetMethod('BuildBrokerStartInfo',$flags)
$parseBroker=$brokerType.GetMethod('TryParseLaunch',$flags)
if(!$parseSupervisor -or !$buildSupervisor -or !$parseBroker){throw 'LAUNCH_CONTRACT_MISSING'}

function Parse-Supervisor {
    param([AllowNull()][AllowEmptyCollection()][string[]]$Vector)
    $p=New-Object 'object[]' 1
    $p[0]=$Vector
    return [bool]$parseSupervisor.Invoke($null,$p)
}
function Build-Supervisor([string]$mode){
    $p=New-Object 'object[]' 1
    $p[0]=$mode
    return $buildSupervisor.Invoke($null,$p)
}
function Parse-Broker {
    param([AllowNull()][AllowEmptyCollection()][string[]]$Vector)
    $p=New-Object 'object[]' 3
    $p[0]=$Vector
    $p[1]=$null
    $p[2]=$null
    $accepted=[bool]$parseBroker.Invoke($null,$p)
    return [pscustomobject]@{Accepted=$accepted;Mode=[string]$p[1];OutputLeaf=[string]$p[2]}
}
function Expect-BuildRejected([string]$mode){
    $rejected=$false
    try{$null=Build-Supervisor $mode}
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
$localData=[Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
$outputRoot=[IO.Path]::GetFullPath((Join-Path $localData 'TaskbarMonitorEnhanced'))
$expectedCpu=Join-Path $outputRoot 'cpu_temp_broker.json'
$expectedGpu=Join-Path $outputRoot 'gpu_temp_broker.json'
$expectedStorage=Join-Path $outputRoot 'storage_temp_broker.json'
$brokerField=$supervisorType.GetField('BrokerPath',$flags)
$cpuField=$supervisorType.GetField('CpuOutput',$flags)
$gpuField=$supervisorType.GetField('GpuOutput',$flags)
$storageField=$supervisorType.GetField('StorageOutput',$flags)
if(!$brokerField -or !$cpuField -or !$gpuField -or !$storageField){throw 'SUPERVISOR_PATH_FIELDS_MISSING'}
$cases=0

$supervisorFixtures=@(
    [pscustomobject]@{Vector=[string[]]@()},
    [pscustomobject]@{Vector=[string[]]@('--broker',$brokerPath,'--output',$expectedCpu)},
    [pscustomobject]@{Vector=[string[]]@('--output',$expectedCpu,'--broker',$brokerPath)},
    [pscustomobject]@{Vector=[string[]]@('--broker',(Join-Path $env:WINDIR 'System32\cmd.exe'),'--output',(Join-Path $env:WINDIR 'win.ini'))}
)
foreach($fixture in $supervisorFixtures){
    if(!(Parse-Supervisor -Vector $fixture.Vector)){throw 'SUPERVISOR_INSTALLED_OR_LEGACY_CONTRACT_REJECTED'}
    if(![string]::Equals([string]$brokerField.GetValue($null),$brokerPath,[StringComparison]::OrdinalIgnoreCase)){throw 'SUPERVISOR_BROKER_PATH_NOT_ASSEMBLY_SIBLING'}
    foreach($pair in @(
        @{field=$cpuField;expected=$expectedCpu},
        @{field=$gpuField;expected=$expectedGpu},
        @{field=$storageField;expected=$expectedStorage}
    )){
        if(![string]::Equals([string]$pair.field.GetValue($null),[string]$pair.expected,[StringComparison]::OrdinalIgnoreCase)){throw 'SUPERVISOR_OUTPUT_PATH_NOT_FIXED_KNOWN_FOLDER'}
    }
    $cases++
    foreach($mode in @('--run-cpu','--run-gpu','--once-storage')){
        $psi=Build-Supervisor $mode
        if(![string]::Equals($psi.FileName,$brokerPath,[StringComparison]::OrdinalIgnoreCase) -or
           ![string]::Equals($psi.WorkingDirectory,[IO.Path]::GetDirectoryName($brokerPath),[StringComparison]::OrdinalIgnoreCase) -or
           $psi.Arguments -cne $mode -or $psi.UseShellExecute -or !$psi.CreateNoWindow){
            throw 'UNEXPECTED_PROCESS_SPEC'
        }
        $parsed=[TbmeArgvFixture]::Parse('fixture.exe '+$psi.Arguments)
        if($parsed.Length -ne 2 -or $parsed[1] -cne $mode){throw 'PATH_OR_EXTRA_ARG_CROSSED_PROCESS_BOUNDARY'}
        $cases++
    }
}
$supervisorNegative=@(
    [pscustomobject]@{Vector=[string[]]@()},
    [pscustomobject]@{Vector=[string[]]@('--broker')},
    [pscustomobject]@{Vector=[string[]]@('--broker',$brokerPath)},
    [pscustomobject]@{Vector=[string[]]@('--broker',$brokerPath,'--broker',$brokerPath)},
    [pscustomobject]@{Vector=[string[]]@('--unknown','value','--output',$expectedCpu)},
    [pscustomobject]@{Vector=[string[]]@('--broker','','--output',$expectedCpu)},
    [pscustomobject]@{Vector=[string[]]@('--output',$expectedCpu,'--broker','')},
    [pscustomobject]@{Vector=[string[]]@('--broker',$brokerPath,'--output',$expectedCpu,'--extra','value')},
    [pscustomobject]@{Vector=[string[]]@('--output',$expectedCpu)}
)
foreach($fixture in $supervisorNegative){
    if($fixture.Vector.Length -eq 0){continue}
    if(Parse-Supervisor -Vector $fixture.Vector){throw 'UNEXPECTED_SUPERVISOR_ARGUMENT_ADMITTED'}
    if($brokerField.GetValue($null) -or $cpuField.GetValue($null) -or $gpuField.GetValue($null) -or $storageField.GetValue($null)){
        throw 'SUPERVISOR_REJECTION_DID_NOT_CLEAR_LAUNCH_STATE'
    }
    Expect-BuildRejected '--run-cpu'
    $cases++
}

$brokerPositive=@(
    @{vector=[string[]]@('--run-cpu');mode='--run-cpu';leaf='cpu_temp_broker.json'},
    @{vector=[string[]]@('--run');mode='--run-cpu';leaf='cpu_temp_broker.json'},
    @{vector=[string[]]@('--run-gpu');mode='--run-gpu';leaf='gpu_temp_broker.json'},
    @{vector=[string[]]@('--once');mode='--once-cpu';leaf='cpu_temp_broker.json'},
    @{vector=[string[]]@('--once-cpu');mode='--once-cpu';leaf='cpu_temp_broker.json'},
    @{vector=[string[]]@('--once-gpu');mode='--once-gpu';leaf='gpu_temp_broker.json'},
    @{vector=[string[]]@('--once-storage');mode='--once-storage';leaf='storage_temp_broker.json'}
)
foreach($fixture in $brokerPositive){
    $result=Parse-Broker -Vector $fixture.vector
    if(!$result.Accepted -or $result.Mode -cne $fixture.mode -or $result.OutputLeaf -cne $fixture.leaf){
        throw 'BROKER_FIXED_MODE_OR_OUTPUT_MAPPING_FAILED'
    }
    $cases++
}
$brokerNegative=@(
    [pscustomobject]@{Vector=[string[]]@()},
    [pscustomobject]@{Vector=[string[]]@('--run-cpu',$expectedCpu)},
    [pscustomobject]@{Vector=[string[]]@('--run-gpu',$expectedGpu)},
    [pscustomobject]@{Vector=[string[]]@('--once-storage',$expectedStorage)},
    [pscustomobject]@{Vector=[string[]]@('--run-cpu','C:\Windows\System32\cmd.exe')},
    [pscustomobject]@{Vector=[string[]]@('--unknown')},
    [pscustomobject]@{Vector=[string[]]@('')},
    [pscustomobject]@{Vector=[string[]]@('--once-storage','"C:\Windows\win.ini"')},
    [pscustomobject]@{Vector=[string[]]@('--run-cpu','..\win.ini')}
)
foreach($fixture in $brokerNegative){
    $result=Parse-Broker -Vector $fixture.Vector
    if($result.Accepted -or $result.Mode -or $result.OutputLeaf){throw 'UNEXPECTED_BROKER_ARGUMENT_ADMITTED'}
    $cases++
}
Expect-BuildRejected '--unsupported-mode'
$cases++
# A caller-provided LOCALAPPDATA/TEMP must not redirect broker output or
# temporary negative-fixture paths, even when the installed identity is fixed.
$nativeFolderType=$supervisorAssembly.GetType('SensorWindowsFolders',$true)
$nativeFolderMethod=$nativeFolderType.GetMethod('LocalAppData',$flags)
if(!$nativeFolderMethod){throw 'SENSOR_NATIVE_ROOT_METHOD_MISSING'}
$previousLocal=[Environment]::GetEnvironmentVariable('LOCALAPPDATA','Process')
$previousTemp=[Environment]::GetEnvironmentVariable('TEMP','Process')
$previousTmp=[Environment]::GetEnvironmentVariable('TMP','Process')
try {
    foreach($name in @('LOCALAPPDATA','TEMP','TMP')){
        [Environment]::SetEnvironmentVariable($name,'Z:\TBME_SENSOR_ENV_POISON','Process')
    }
    $observed=[string]$nativeFolderMethod.Invoke($null,[object[]]@())
    if(-not [string]::Equals([IO.Path]::GetFullPath($observed),[IO.Path]::GetFullPath($localData),[StringComparison]::OrdinalIgnoreCase)){
        throw 'SENSOR_NATIVE_ROOT_REDIRECTED_BY_PROCESS_ENV'
    }
    if(!(Parse-Supervisor -Vector ([string[]]@())) -or
        -not [string]::Equals([string]$cpuField.GetValue($null),$expectedCpu,[StringComparison]::OrdinalIgnoreCase) -or
        -not [string]::Equals([string]$gpuField.GetValue($null),$expectedGpu,[StringComparison]::OrdinalIgnoreCase) -or
        -not [string]::Equals([string]$storageField.GetValue($null),$expectedStorage,[StringComparison]::OrdinalIgnoreCase)){
        throw 'SENSOR_BROKER_OUTPUT_ENV_REDIRECT'
    }
    $cases+=2
    'TBME_SENSOR_NATIVE_LOCALAPPDATA_ENV_POISON_PASS'
} finally {
    [Environment]::SetEnvironmentVariable('LOCALAPPDATA',$previousLocal,'Process')
    [Environment]::SetEnvironmentVariable('TEMP',$previousTemp,'Process')
    [Environment]::SetEnvironmentVariable('TMP',$previousTmp,'Process')
}
"TBME_SENSOR_LAUNCH_CONTRACT_PASS Cases=$cases"
