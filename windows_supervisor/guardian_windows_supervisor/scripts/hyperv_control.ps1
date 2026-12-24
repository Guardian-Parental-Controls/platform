param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Status', 'Launch', 'Pause', 'Unpause', 'Stop', 'Remove')]
    [string]$Action,
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^guardian-ws-ws_[A-Za-z0-9_-]{12,32}$')]
    [string]$VmName,
    [string]$BaseImagePath = '',
    [string]$DiffDiskPath = '',
    [ValidateRange(1, 4)]
    [int]$CpuCores = 2,
    [ValidateRange(512, 8192)]
    [int]$MemoryMb = 4096
)

# Fixed Hyper-V lifecycle script for Guardian Windows workspaces.
#
# The VM is always created with no network adapter (no virtual switch is
# ever attached and any adapter is removed and re-checked before the VM starts),
# no GPU/USB passthrough, and a per-workspace differencing disk whose parent is
# the operator-supplied base .vhdx image. Only the fixed validated parameters
# above are used; no expression or string is evaluated as code.

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

function Get-GuardianVm {
    param([Parameter(Mandatory = $true)][string]$Name)
    return Get-VM -Name $Name -ErrorAction SilentlyContinue
}

function Assert-GuardianPaths {
    param([switch]$RequireBase)
    if ([string]::IsNullOrWhiteSpace($DiffDiskPath)) {
        throw 'DiffDiskPath is required.'
    }
    if (-not $DiffDiskPath.EndsWith('.vhdx', [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'DiffDiskPath must be a .vhdx file.'
    }
    if ($RequireBase) {
        if ([string]::IsNullOrWhiteSpace($BaseImagePath)) {
            throw 'BaseImagePath is required.'
        }
        if (-not (Test-Path -LiteralPath $BaseImagePath -PathType Leaf)) {
            throw 'Base workspace .vhdx image is missing.'
        }
        if (-not $BaseImagePath.EndsWith('.vhdx', [System.StringComparison]::OrdinalIgnoreCase)) {
            throw 'BaseImagePath must be a .vhdx file.'
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($BaseImagePath)) {
        $baseFull = [System.IO.Path]::GetFullPath($BaseImagePath)
        $diffFull = [System.IO.Path]::GetFullPath($DiffDiskPath)
        if ($baseFull -eq $diffFull) {
            throw 'Refusing to use the base image as a differencing disk.'
        }
    }
}

function Assert-NoNetworkAdapter {
    param([Parameter(Mandatory = $true)][string]$Name)
    $adapters = @(Get-VMNetworkAdapter -VMName $Name -ErrorAction SilentlyContinue)
    if ($adapters.Count -gt 0) {
        throw 'The workspace VM must not have a network adapter.'
    }
}

function Remove-GuardianNetworkAdapters {
    param([Parameter(Mandatory = $true)][string]$Name)
    $adapters = @(Get-VMNetworkAdapter -VMName $Name -ErrorAction SilentlyContinue)
    foreach ($adapter in $adapters) {
        Remove-VMNetworkAdapter -VMName $Name -Name $adapter.Name -ErrorAction Stop | Out-Null
    }
    Assert-NoNetworkAdapter -Name $Name
}

if ($Action -eq 'Status') {
    $vm = Get-GuardianVm -Name $VmName
    if ($null -eq $vm) {
        Write-Output 'missing'
        exit 0
    }
    $state = $vm.State.ToString().ToLowerInvariant()
    switch ($state) {
        'running' { Write-Output 'running' }
        'paused' { Write-Output 'paused' }
        default { Write-Output 'stopped' }
    }
    exit 0
}

if ($Action -eq 'Launch') {
    Assert-GuardianPaths -RequireBase
    $vm = Get-GuardianVm -Name $VmName
    if ($null -eq $vm) {
        $diffDirectory = Split-Path -Parent $DiffDiskPath
        if (-not (Test-Path -LiteralPath $diffDirectory -PathType Container)) {
            New-Item -ItemType Directory -Path $diffDirectory -Force | Out-Null
        }
        if (Test-Path -LiteralPath $DiffDiskPath) {
            Remove-Item -LiteralPath $DiffDiskPath -Force
        }
        New-VHD -Path $DiffDiskPath -ParentPath $BaseImagePath -Differencing | Out-Null
        New-VM -Name $VmName -MemoryStartupBytes ($MemoryMb * 1MB) -VHDPath $DiffDiskPath -Generation 2 | Out-Null
        Set-VMProcessor -VMName $VmName -Count $CpuCores | Out-Null
        Set-VMMemory -VMName $VmName -StartupBytes ($MemoryMb * 1MB) -DynamicMemory:$false | Out-Null
        Remove-GuardianNetworkAdapters -Name $VmName
        Assert-NoNetworkAdapter -Name $VmName
        Start-VM -Name $VmName | Out-Null
        Write-Output 'running'
        exit 0
    }
    Assert-NoNetworkAdapter -Name $VmName
    $state = $vm.State.ToString().ToLowerInvariant()
    if ($state -eq 'running') {
        Write-Output 'running'
        exit 0
    }
    if ($state -eq 'paused') {
        Resume-VM -Name $VmName | Out-Null
        Write-Output 'running'
        exit 0
    }
    Set-VMProcessor -VMName $VmName -Count $CpuCores | Out-Null
    Set-VMMemory -VMName $VmName -StartupBytes ($MemoryMb * 1MB) -DynamicMemory:$false | Out-Null
    Remove-GuardianNetworkAdapters -Name $VmName
    Start-VM -Name $VmName | Out-Null
    Write-Output 'running'
    exit 0
}

if ($Action -eq 'Pause') {
    $vm = Get-GuardianVm -Name $VmName
    if ($null -eq $vm) {
        throw 'Workspace VM does not exist.'
    }
    Assert-NoNetworkAdapter -Name $VmName
    $state = $vm.State.ToString().ToLowerInvariant()
    if ($state -eq 'paused') {
        Write-Output 'paused'
        exit 0
    }
    if ($state -ne 'running') {
        throw 'Workspace VM is not running and cannot be paused.'
    }
    Suspend-VM -Name $VmName | Out-Null
    Write-Output 'paused'
    exit 0
}

if ($Action -eq 'Unpause') {
    $vm = Get-GuardianVm -Name $VmName
    if ($null -eq $vm) {
        throw 'Workspace VM does not exist.'
    }
    Assert-NoNetworkAdapter -Name $VmName
    $state = $vm.State.ToString().ToLowerInvariant()
    if ($state -eq 'running') {
        Write-Output 'running'
        exit 0
    }
    if ($state -ne 'paused') {
        throw 'Workspace VM is not paused and cannot be resumed.'
    }
    Resume-VM -Name $VmName | Out-Null
    Write-Output 'running'
    exit 0
}

if ($Action -eq 'Stop') {
    $vm = Get-GuardianVm -Name $VmName
    if ($null -eq $vm) {
        Write-Output 'stopped'
        exit 0
    }
    $state = $vm.State.ToString().ToLowerInvariant()
    if ($state -eq 'off') {
        Write-Output 'stopped'
        exit 0
    }
    Assert-NoNetworkAdapter -Name $VmName
    if ($state -eq 'paused') {
        Resume-VM -Name $VmName -ErrorAction SilentlyContinue | Out-Null
    }
    Stop-VM -Name $VmName -Force | Out-Null
    Start-Sleep -Milliseconds 500
    $vm = Get-GuardianVm -Name $VmName
    if ($null -ne $vm) {
        $state = $vm.State.ToString().ToLowerInvariant()
        if ($state -ne 'off') {
            Stop-VM -Name $VmName -TurnOff -Force | Out-Null
        }
    }
    Write-Output 'stopped'
    exit 0
}

if ($Action -eq 'Remove') {
    Assert-GuardianPaths
    $vm = Get-GuardianVm -Name $VmName
    if ($null -ne $vm) {
        $state = $vm.State.ToString().ToLowerInvariant()
        if ($state -ne 'off') {
            Stop-VM -Name $VmName -TurnOff -Force -ErrorAction SilentlyContinue | Out-Null
        }
        Remove-VM -Name $VmName -Force | Out-Null
    }
    if (Test-Path -LiteralPath $DiffDiskPath -PathType Leaf) {
        Remove-Item -LiteralPath $DiffDiskPath -Force
    }
    Write-Output 'removed'
    exit 0
}

throw 'Unsupported Hyper-V action.'
