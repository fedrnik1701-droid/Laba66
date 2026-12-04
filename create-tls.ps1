param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Za-z\p{L}-]+$')][string] $StudentId,
    [Parameter(Mandatory)][string] $IssuingStore,
    [string] $OutputDirectory = "$PSScriptRoot/tls"
)

$ErrorActionPreference = 'Stop'
if ($env:TLS_STORE_PASSWORD.Length -lt 6) {
    throw 'Set TLS_STORE_PASSWORD to a password of at least six characters.'
}
$keytool = if ($env:JAVA_HOME) { Join-Path $env:JAVA_HOME 'bin/keytool.exe' } else { 'keytool.exe' }
$root = Join-Path $PSScriptRoot 'course-root-ca.crt'
$issuer = (Resolve-Path -LiteralPath $IssuingStore).Path
$out = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $out) { throw "Output directory already exists: $out" }

function Invoke-Keytool {
    & $keytool @args
    if ($LASTEXITCODE -ne 0) { throw "keytool failed: $($args[0])" }
}

$rootInfo = Invoke-Keytool -printcert -file $root
$issuerInfo = Invoke-Keytool -list -v -keystore $issuer -storetype PKCS12 -alias courseca -storepass courseCAPass
if (($rootInfo -join ' ') -notmatch '9A:D6:EC:24:B4:E6:18:A8:2C:4B:F7:E1:9C:8A:F3:F4:E0:22:68:03:A3:97:74:5C:98:79:F7:DC:06:11:36:DF' -or
    ($issuerInfo -join ' ') -notmatch 'CB:5A:38:65:37:04:ED:D8:FA:96:4E:89:7E:FE:53:C4:9C:BD:1B:5C:C4:E2:88:F3:73:0F:92:FB:FC:76:E6:7F') {
    throw 'Course CA fingerprints do not match.'
}

New-Item -ItemType Directory -Path $out | Out-Null
Push-Location -LiteralPath $out
try {
    $store = @('-storetype', 'PKCS12', '-storepass:env', 'TLS_STORE_PASSWORD')
    Invoke-Keytool -exportcert -alias courseca -keystore $issuer -storepass courseCAPass -file course-issuing-ca.crt
    $courseRoot = [Security.Cryptography.X509Certificates.X509Certificate2]::new($root)
    $courseIssuer = [Security.Cryptography.X509Certificates.X509Certificate2]::new((Join-Path $out 'course-issuing-ca.crt'))
    $issuerEnd = @($courseRoot.NotAfter, $courseIssuer.NotAfter) | Sort-Object | Select-Object -First 1
    $caDays = [Math]::Min(30, [Math]::Floor(($issuerEnd - (Get-Date)).TotalDays))
    if ($caDays -lt 2) { throw 'Course CA validity is too short. Request an updated course CA.' }
    $serverDays = [Math]::Min(14, $caDays - 1)

    Invoke-Keytool -genkeypair -alias libraryca -keyalg RSA -keysize 3072 -validity $caDays -dname "CN=RBPO Library CA $StudentId" -keystore library-ca.p12 @store
    Invoke-Keytool -certreq -alias libraryca -keystore library-ca.p12 @store -file library-ca.csr
    Invoke-Keytool -gencert -alias courseca -keystore $issuer -storepass courseCAPass -infile library-ca.csr -outfile library-ca-reply.pem -rfc -validity $caDays -ext 'BC:critical=ca:true,pathlen:0' -ext 'KU:critical=keyCertSign'
    Invoke-Keytool -importcert -noprompt -alias root -file $root -keystore library-ca.p12 @store
    Invoke-Keytool -importcert -noprompt -alias courseca -file course-issuing-ca.crt -keystore library-ca.p12 @store
    Invoke-Keytool -importcert -noprompt -alias libraryca -file library-ca-reply.pem -keystore library-ca.p12 @store
    Invoke-Keytool -exportcert -rfc -alias libraryca -keystore library-ca.p12 @store -file library-ca.crt

    Invoke-Keytool -genkeypair -alias server -keyalg RSA -keysize 2048 -validity $serverDays -dname "CN=RBPO Library Server $StudentId" -keystore server.p12 @store
    Invoke-Keytool -certreq -alias server -keystore server.p12 @store -file server.csr -ext 'SAN=dns:localhost,ip:127.0.0.1'
    Invoke-Keytool -gencert -alias libraryca -keystore library-ca.p12 @store -infile server.csr -outfile server-reply.pem -rfc -validity $serverDays -ext 'BC:critical=ca:false' -ext 'KU:critical=digitalSignature' -ext 'EKU=serverAuth' -ext 'SAN=dns:localhost,ip:127.0.0.1'
    Invoke-Keytool -importcert -noprompt -alias root -file $root -keystore server.p12 @store
    Invoke-Keytool -importcert -noprompt -alias courseca -file course-issuing-ca.crt -keystore server.p12 @store
    Invoke-Keytool -importcert -noprompt -alias libraryca -file library-ca.crt -keystore server.p12 @store
    Invoke-Keytool -importcert -noprompt -alias server -file server-reply.pem -keystore server.p12 @store
    Invoke-Keytool -exportcert -rfc -alias server -keystore server.p12 @store -file server.crt
    Invoke-Keytool -list -v -alias server -keystore server.p12 @store
} finally {
    Pop-Location
}
