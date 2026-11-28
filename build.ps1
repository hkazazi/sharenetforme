# Reproducible, metadata-free build.
#
# -trimpath      : no local file paths inside the binary
# -buildvcs=false: no git remote/revision/author stamped into the binary
# -s -w          : no symbol table or DWARF debug info
#
# Output: ShareNet.exe in the repository root.

$ErrorActionPreference = "Stop"
Push-Location (Join-Path $PSScriptRoot "src")
try {
    $env:CGO_ENABLED = "0"
    go build -trimpath -buildvcs=false `
        -ldflags "-s -w -H windowsgui" `
        -o "..\ShareNet.exe" .
    if ($LASTEXITCODE -ne 0) { throw "go build failed" }
    Write-Host "built ..\ShareNet.exe"
} finally {
    Pop-Location
}
