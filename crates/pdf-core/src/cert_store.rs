//! Signing with a certificate from the Windows certificate store.
//!
//! Token drivers (SafeNet eToken, as used by DigiSign and certSIGN) and cloud-signature agents
//! publish their certificates there. The key never leaves the token, and the PIN is typed into
//! the driver's own window: Paperbat neither asks for it nor sees it.
//!
//! The store is reached through the Windows PowerShell that ships with Windows, so this crate
//! can keep `#![forbid(unsafe_code)]`. Values are passed as environment variables, never spliced
//! into the script.

use crate::der::{seq, tlv};
use crate::digital_sign::{
    CertificateInfo, SignOptions, SignatureAlgorithm, SignerCertificate, sign_pdf_with,
};
use crate::{PdfError, Result};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::path::Path;

// Only single quotes inside these scripts: they are passed as one command-line argument.
const PRELUDE: &str = r"
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$store = New-Object System.Security.Cryptography.X509Certificates.X509Store 'My', 'CurrentUser'
$store.Open('ReadOnly')
function Fail($e) {
  while ($e.InnerException) { $e = $e.InnerException }
  Write-Output ('ERR|' + ('{0:X8}' -f $e.HResult) + '|' + ($e.Message -replace '\s+', ' '))
  exit 0
}
";

const LIST: &str = r"
try {
  foreach ($c in $store.Certificates) {
    if ($c.HasPrivateKey) {
      Write-Output ('CERT|' + $c.Thumbprint + '|' + [Convert]::ToBase64String($c.RawData))
    }
  }
} catch { Fail $_.Exception }
";

const DETAILS: &str = r"
try {
  $c = $store.Certificates | Where-Object { $_.Thumbprint -eq $env:PAPERBAT_THUMBPRINT } | Select-Object -First 1
  if (-not $c) { Write-Output 'ERR|0|NOTFOUND'; exit 0 }
  Write-Output ('CERT|' + $c.Thumbprint + '|' + [Convert]::ToBase64String($c.RawData))
  $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
  $chain.ChainPolicy.RevocationMode = 'NoCheck'
  $chain.ChainPolicy.UrlRetrievalTimeout = [TimeSpan]::FromSeconds(3)
  [void]$chain.Build($c)
  foreach ($el in $chain.ChainElements) {
    $x = $el.Certificate
    if ($x.Thumbprint -ne $c.Thumbprint -and $x.Subject -ne $x.Issuer) {
      Write-Output ('CHAIN|' + [Convert]::ToBase64String($x.RawData))
    }
  }
  Write-Output ('OFFSET|' + [int][TimeZoneInfo]::Local.GetUtcOffset([DateTime]::UtcNow).TotalMinutes)
} catch { Fail $_.Exception }
";

const SIGN: &str = r"
try {
  $c = $store.Certificates | Where-Object { $_.Thumbprint -eq $env:PAPERBAT_THUMBPRINT } | Select-Object -First 1
  if (-not $c) { Write-Output 'ERR|0|NOTFOUND'; exit 0 }
  $hash = [Convert]::FromBase64String($env:PAPERBAT_DIGEST)
  if ($env:PAPERBAT_KEY -eq 'RSA') {
    $sha = [System.Security.Cryptography.HashAlgorithmName]::SHA256
    $pad = [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
    $key = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($c)
    $sig = $key.SignHash($hash, $sha, $pad)
    $pub = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($c)
    $ok = $pub.VerifyHash($hash, $sig, $sha, $pad)
  } else {
    $key = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($c)
    $sig = $key.SignHash($hash)
    $pub = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($c)
    $ok = $pub.VerifyHash($hash, $sig)
  }
  if (-not $ok) { Write-Output 'ERR|0|MISMATCH'; exit 0 }
  Write-Output ('SIG|' + [Convert]::ToBase64String($sig))
} catch { Fail $_.Exception }
";

fn run_powershell(body: &str, vars: &[(&str, &str)]) -> Result<Vec<Vec<String>>> {
    if !cfg!(windows) {
        return Err(PdfError::Signing(
            "Signing with a certificate is only available on Windows.".into(),
        ));
    }
    // Full path, so a planted powershell.exe elsewhere on PATH is never picked up.
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let exe = format!(r"{root}\System32\WindowsPowerShell\v1.0\powershell.exe");
    let mut cmd = std::process::Command::new(exe);
    cmd.args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command"])
        .arg(format!("{PRELUDE}{body}"))
        .stdin(std::process::Stdio::null());
    for (key, value) in vars {
        cmd.env(key, value);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let out = cmd.output().map_err(|e| {
        PdfError::Signing(format!("Could not open the Windows certificate store: {e}"))
    })?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let rows = parse_rows(&stdout)?;
    if rows.is_empty() && !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(PdfError::Signing(format!(
            "Could not open the Windows certificate store: {}",
            stderr.lines().next().unwrap_or("unknown error")
        )));
    }
    Ok(rows)
}

fn parse_rows(stdout: &str) -> Result<Vec<Vec<String>>> {
    let mut rows = Vec::new();
    for line in stdout.lines() {
        let cells: Vec<String> = line.trim().splitn(3, '|').map(str::to_string).collect();
        match cells[0].as_str() {
            "ERR" => return Err(friendly_error(&cells)),
            "CERT" | "CHAIN" | "OFFSET" | "SIG" if cells.len() > 1 => rows.push(cells),
            _ => {}
        }
    }
    Ok(rows)
}

fn friendly_error(cells: &[String]) -> PdfError {
    let code = cells.get(1).map_or("", String::as_str);
    let message = cells.get(2).map_or("", String::as_str);
    let text = match (code, message) {
        (_, "NOTFOUND") => {
            "The certificate is no longer available. Plug in the token and try again.".into()
        }
        (_, "MISMATCH") => "The token returned an invalid signature. Nothing was signed.".into(),
        ("8010006E" | "800704C7", _) => "Signing was cancelled. Nothing was signed.".into(),
        ("8010006B", _) => "Wrong PIN. Repeated wrong PINs can lock the token.".into(),
        ("8010006C", _) => "The token is locked after too many wrong PINs.".into(),
        ("80090016" | "8009000D" | "8010000C" | "80100069" | "8010002E", _) => {
            "The token was not found. Plug it in, wait a few seconds and try again.".into()
        }
        _ => format!("Windows could not sign: {message} (0x{code})"),
    };
    PdfError::Signing(text)
}

fn decode(cell: &str) -> Result<Vec<u8>> {
    STANDARD
        .decode(cell)
        .map_err(|_| PdfError::Signing("Unexpected answer from the certificate store.".into()))
}

fn check_thumbprint(thumbprint: &str) -> Result<()> {
    if thumbprint.len() == 40 && thumbprint.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(PdfError::Signing("Invalid certificate thumbprint.".into()))
    }
}

/// Certificates of the current user that can sign documents, qualified and current ones first.
pub fn list_certificates() -> Result<Vec<CertificateInfo>> {
    let mut list = Vec::new();
    for row in run_powershell(LIST, &[])? {
        if let ("CERT", Some(der)) = (row[0].as_str(), row.get(2))
            && let Ok(cert) = SignerCertificate::from_der(decode(der)?, Vec::new(), &row[1])
            && cert.info().can_sign
        {
            list.push(cert.info().clone());
        }
    }
    list.sort_by(|a, b| {
        (b.is_current, b.is_qualified, &b.valid_until).cmp(&(
            a.is_current,
            a.is_qualified,
            &a.valid_until,
        ))
    });
    Ok(list)
}

/// ECDSA `r || s` as returned by Windows, re-encoded as the DER sequence CMS requires.
fn ecdsa_to_der(raw: &[u8]) -> Vec<u8> {
    let (r, s) = raw.split_at(raw.len() / 2);
    let int = |v: &[u8]| {
        let start = v.iter().take_while(|b| **b == 0).count().min(v.len() - 1);
        let mut body = v[start..].to_vec();
        if body[0] & 0x80 != 0 {
            body.insert(0, 0);
        }
        tlv(0x02, &body)
    };
    seq(&[&int(r), &int(s)])
}

/// Sign with the store certificate that has this thumbprint. Windows shows the PIN prompt.
pub fn sign_pdf_with_store_certificate(
    input: &Path,
    output: &Path,
    thumbprint: &str,
    opts: &SignOptions,
) -> Result<()> {
    check_thumbprint(thumbprint)?;
    let mut leaf = None;
    let mut chain = Vec::new();
    let mut opts = opts.clone();
    for row in run_powershell(DETAILS, &[("PAPERBAT_THUMBPRINT", thumbprint)])? {
        match (row[0].as_str(), row.get(2)) {
            ("CERT", Some(der)) => leaf = Some(decode(der)?),
            ("CHAIN", _) => chain.push(decode(&row[1])?),
            ("OFFSET", _) => opts.utc_offset_minutes = row[1].parse().unwrap_or(0),
            _ => {}
        }
    }
    let leaf = leaf
        .ok_or_else(|| PdfError::Signing("Unexpected answer from the certificate store.".into()))?;
    let cert = SignerCertificate::from_der(leaf, chain, thumbprint)?;
    let algorithm = cert.algorithm();

    sign_pdf_with(input, output, &cert, &opts, |digest| {
        let rows = run_powershell(
            SIGN,
            &[
                ("PAPERBAT_THUMBPRINT", thumbprint),
                ("PAPERBAT_DIGEST", &STANDARD.encode(digest)),
                (
                    "PAPERBAT_KEY",
                    match algorithm {
                        SignatureAlgorithm::RsaSha256 => "RSA",
                        SignatureAlgorithm::EcdsaSha256 => "EC",
                    },
                ),
            ],
        )?;
        let raw = rows
            .iter()
            .find(|r| r[0] == "SIG")
            .map(|r| decode(&r[1]))
            .transpose()?
            .filter(|s| s.len() >= 64)
            .ok_or_else(|| PdfError::Signing("The token did not return a signature.".into()))?;
        Ok(match algorithm {
            SignatureAlgorithm::RsaSha256 => raw,
            SignatureAlgorithm::EcdsaSha256 => ecdsa_to_der(&raw),
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_answers_are_parsed_and_errors_explained() {
        let rows = parse_rows("CERT|AB|QUJD\r\nnoise\r\nOFFSET|120\r\n").unwrap();
        assert_eq!(rows.len(), 2);
        let err = parse_rows("ERR|8010006E|The action was cancelled").unwrap_err();
        assert!(err.to_string().contains("cancelled"));
        assert!(check_thumbprint("'; Remove-Item x").is_err());
    }

    #[test]
    fn scripts_survive_command_line_quoting() {
        for script in [PRELUDE, LIST, DETAILS, SIGN] {
            assert!(!script.contains('"'));
        }
    }

    #[test]
    fn ecdsa_integers_are_minimal_and_positive() {
        let mut raw = vec![0u8; 64];
        raw[31] = 0x80;
        raw[63] = 0x01;
        assert_eq!(
            ecdsa_to_der(&raw),
            [0x30, 0x07, 0x02, 0x02, 0x00, 0x80, 0x02, 0x01, 0x01]
        );
    }
}
