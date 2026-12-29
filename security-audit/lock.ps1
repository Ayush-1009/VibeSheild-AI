# Run from the repository root with uv. Review the diff before deploying.
$ErrorActionPreference = 'Stop'
$targets = @(
    'backend/requirements', 'backend/requirements-broker',
    'backend/requirements-test', 'backend/requirements-test-win',
    'ai_service/requirements', 'ai_service/requirements-test',
    'ml/requirements', 'scanner_sandbox/requirements'
)
foreach ($target in $targets) {
    $inputFile = $target.Replace('-win', '') + '.txt'
    $platform = 'linux'
    if ($target -match 'ml/|-win') { $platform = 'windows' }
    if ($target -match 'scanner_sandbox') { $platform = 'x86_64-manylinux_2_40' }
    $options = @()
    if ($target -match 'ai_service|ml/') { $options = @('--torch-backend','cpu') }
    if ($target -match 'requirements-test$') {
        $options += @('--constraint', ($target.Replace('-test','') + '.lock'))
    }
    uv pip compile $inputFile --upgrade --python-version 3.12 --python-platform $platform --generate-hashes --only-binary :all: --no-annotate --no-header --no-strip-markers @options --quiet -o "$target.lock"
    if ($LASTEXITCODE -ne 0) { throw "Failed to lock $target" }
}
