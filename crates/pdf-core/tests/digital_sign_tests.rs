//! Signs with throwaway OpenSSL keys and checks the result with OpenSSL.
//! Skipped when `openssl` is not installed.

use lopdf::{Document, Object, dictionary};
use pdf_core::{
    NormalizedRect, PdfError, SignOptions, SignerCertificate, add_watermark, create_sample_pdf,
    inspect_pdf, list_signatures, render_page_png, rotate_pages, sign_pdf_with,
};
use std::path::{Path, PathBuf};
use std::process::Command;

fn openssl(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new("openssl")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap()
}

struct Identity {
    dir: PathBuf,
    leaf: Vec<u8>,
    ca: Vec<u8>,
}

impl Identity {
    fn new(name: &str, ec: bool) -> Option<Self> {
        Command::new("openssl").arg("version").output().ok()?;
        let dir = std::env::var_os("PAPERBAT_SIGN_TEST_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join(format!("paperbat_sign_{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("leaf.cnf"),
            "basicConstraints=CA:FALSE\nkeyUsage=critical,nonRepudiation\n\
             1.3.6.1.5.5.7.1.3=DER:30:0A:30:08:06:06:04:00:8E:46:01:01\n",
        )
        .unwrap();
        let key: &[&str] = if ec {
            &["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"]
        } else {
            &["-newkey", "rsa:2048"]
        };
        let run = |args: &[&str]| {
            let out = openssl(&dir, args);
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
            "-days",
            "30",
            "-subj",
            "/C=RO/O=Paperbat Test/CN=Paperbat Test CA",
        ]);
        let mut req = vec![
            "req", "-new", "-nodes", "-utf8", "-keyout", "leaf.key", "-out", "leaf.csr",
        ];
        req.extend_from_slice(key);
        // From a file: Windows would garble the diacritics in a command-line argument
        std::fs::write(
            dir.join("req.cnf"),
            "[req]\nprompt=no\nutf8=yes\nstring_mask=utf8only\ndistinguished_name=dn\n\
             [dn]\nC=RO\nCN=Ștefan-Țuțu Brânză Ionescu\n",
        )
        .unwrap();
        req.extend_from_slice(&["-config", "req.cnf"]);
        run(&req);
        run(&[
            "x509",
            "-req",
            "-in",
            "leaf.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-days",
            "20",
            "-extfile",
            "leaf.cnf",
            "-out",
            "leaf.pem",
        ]);
        run(&[
            "x509", "-in", "leaf.pem", "-outform", "DER", "-out", "leaf.der",
        ]);
        run(&["x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der"]);
        Some(Self {
            leaf: std::fs::read(dir.join("leaf.der")).unwrap(),
            ca: std::fs::read(dir.join("ca.der")).unwrap(),
            dir,
        })
    }

    fn certificate(&self) -> SignerCertificate {
        SignerCertificate::from_der(self.leaf.clone(), vec![self.ca.clone()], "").unwrap()
    }

    fn sign(&self, input: &Path, output: &Path, opts: &SignOptions) -> Result<(), PdfError> {
        sign_pdf_with(input, output, &self.certificate(), opts, |digest| {
            std::fs::write(self.dir.join("digest.bin"), digest).unwrap();
            let out = openssl(
                &self.dir,
                &[
                    "pkeyutl",
                    "-sign",
                    "-inkey",
                    "leaf.key",
                    "-in",
                    "digest.bin",
                    "-pkeyopt",
                    "digest:sha256",
                ],
            );
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            Ok(out.stdout)
        })
    }

    /// Verify the last signature in the file with OpenSSL, chain included.
    fn verify(&self, pdf: &Path) -> bool {
        let bytes = std::fs::read(pdf).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        let range = text.rsplit("/ByteRange").next().unwrap();
        let nums: Vec<usize> = range[range.find('[').unwrap() + 1..range.find(']').unwrap()]
            .split_whitespace()
            .map(|n| n.parse().unwrap())
            .collect();
        assert_eq!(nums[2] + nums[3], bytes.len());
        let mut content = bytes[..nums[1]].to_vec();
        content.extend_from_slice(&bytes[nums[2]..]);
        std::fs::write(self.dir.join("content.bin"), content).unwrap();
        let hex = &bytes[nums[1] + 1..nums[2] - 1];
        let cms: Vec<u8> = hex
            .chunks_exact(2)
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect();
        std::fs::write(self.dir.join("sig.der"), cms).unwrap();
        openssl(
            &self.dir,
            &[
                "cms",
                "-verify",
                "-binary",
                "-inform",
                "DER",
                "-in",
                "sig.der",
                "-content",
                "content.bin",
                "-CAfile",
                "ca.pem",
                "-purpose",
                "any",
                "-out",
                "verified.bin",
            ],
        )
        .status
        .success()
    }
}

fn visible(page: u32) -> SignOptions {
    SignOptions {
        page,
        rect: Some(NormalizedRect {
            x: 0.55,
            y: 0.78,
            width: 0.38,
            height: 0.1,
        }),
        reason: "Aprobare ofertă".into(),
        location: "Cluj-Napoca".into(),
        romanian: true,
        utc_offset_minutes: 120,
    }
}

#[test]
fn rsa_signatures_verify_and_stack() {
    let Some(id) = Identity::new("rsa", false) else {
        return;
    };
    let cert = id.certificate();
    assert_eq!(cert.info().subject, "Ștefan-Țuțu Brânză Ionescu");
    assert_eq!(cert.info().issuer, "Paperbat Test CA");
    assert!(cert.info().is_qualified && cert.info().is_current && cert.info().can_sign);

    let source = id.dir.join("source.pdf");
    let once = id.dir.join("signed1.pdf");
    let twice = id.dir.join("signed2.pdf");
    create_sample_pdf(&source, 2).unwrap();
    id.sign(&source, &once, &visible(1)).unwrap();
    assert!(id.verify(&once));
    let original = std::fs::read(&source).unwrap();
    assert!(std::fs::read(&once).unwrap().starts_with(&original));
    assert_eq!(inspect_pdf(&once).unwrap().page_count, 2);
    render_page_png(&once, 1, 1.0).unwrap();

    // A second, invisible signature must leave the first one untouched.
    let invisible = SignOptions {
        page: 2,
        ..Default::default()
    };
    id.sign(&once, &twice, &invisible).unwrap();
    assert!(id.verify(&twice));
    assert!(
        std::fs::read(&twice)
            .unwrap()
            .starts_with(&std::fs::read(&once).unwrap())
    );
    let found = list_signatures(&twice).unwrap();
    assert_eq!(found.len(), 2);
    assert!(
        found
            .iter()
            .all(|s| s.signer == "Ștefan-Țuțu Brânză Ionescu")
    );
    assert_eq!(found.iter().filter(|s| s.covers_whole_file).count(), 1);

    // Tampering with one byte is detected.
    let mut bytes = std::fs::read(&once).unwrap();
    bytes[40] ^= 1;
    let tampered = id.dir.join("tampered.pdf");
    std::fs::write(&tampered, bytes).unwrap();
    assert!(!id.verify(&tampered));
}

#[test]
fn ecdsa_signature_verifies_on_rotated_page_and_compressed_xref() {
    let Some(id) = Identity::new("ec", true) else {
        return;
    };
    let source = id.dir.join("source.pdf");
    create_sample_pdf(&source, 1).unwrap();
    for turns in 0..4 {
        let rotated = id.dir.join(format!("rot{turns}.pdf"));
        if turns == 0 {
            std::fs::copy(&source, &rotated).unwrap();
        } else {
            rotate_pages(&source, None, turns * 90, &rotated).unwrap();
        }
        // Object streams + cross-reference stream, as most modern PDFs have
        let mut doc = Document::load(&rotated).unwrap();
        let mut file = std::fs::File::create(&rotated).unwrap();
        doc.save_modern(&mut file).unwrap();
        let signed = id.dir.join(format!("rot{turns}_signed.pdf"));
        id.sign(&rotated, &signed, &visible(1)).unwrap();
        assert!(id.verify(&signed));
        render_page_png(&signed, 1, 1.0).unwrap();
    }
}

#[test]
fn keeps_existing_form_fields_and_refuses_unsafe_input() {
    let Some(id) = Identity::new("forms", false) else {
        return;
    };
    let source = id.dir.join("form.pdf");
    create_sample_pdf(&source, 1).unwrap();
    let mut doc = Document::load(&source).unwrap();
    let field = doc.add_object(dictionary! {
        "FT" => "Tx", "T" => Object::string_literal("Signature1"),
    });
    let fields = doc.add_object(vec![Object::Reference(field)]);
    doc.catalog_mut()
        .unwrap()
        .set("AcroForm", dictionary! { "Fields" => fields });
    // DUKIntegrator declarations carry their XML as an attachment
    let xml = b"<declaratie406/>".to_vec();
    let file = doc.add_object(lopdf::Stream::new(dictionary! {}, xml.clone()));
    let spec = doc.add_object(dictionary! {
        "Type" => "Filespec", "F" => Object::string_literal("d406.xml"),
        "EF" => dictionary! { "F" => file },
    });
    let names = vec![Object::string_literal("d406.xml"), spec.into()];
    doc.catalog_mut().unwrap().set(
        "Names",
        dictionary! { "EmbeddedFiles" => dictionary! { "Names" => names } },
    );
    doc.save(&source).unwrap();
    let signed = id.dir.join("form_signed.pdf");
    id.sign(&source, &signed, &visible(1)).unwrap();
    assert!(id.verify(&signed));
    assert_eq!(pdf_core::list_form_fields(&signed).unwrap().len(), 2);

    let after = Document::load(&signed).unwrap();
    assert!(after.catalog().unwrap().has(b"Names"));
    assert_eq!(
        after.get_object(file).unwrap().as_stream().unwrap().content,
        xml
    );

    // The signature uses the format ANAF accepts, and XFA forms are left to Adobe Reader.
    let bytes = std::fs::read(&signed).unwrap();
    assert!(String::from_utf8_lossy(&bytes).contains("/SubFilter/adbe.pkcs7.detached"));
    let mut doc = Document::load(&source).unwrap();
    doc.catalog_mut().unwrap().set(
        "AcroForm",
        dictionary! { "XFA" => Object::string_literal("x") },
    );
    let xfa = id.dir.join("xfa.pdf");
    doc.save(&xfa).unwrap();
    let err = id.sign(&xfa, &id.dir.join("never.pdf"), &visible(1));
    assert!(err.unwrap_err().to_string().contains("Adobe Reader"));

    // Password-protected files are refused before anything is signed or written.
    let locked = id.dir.join("locked.pdf");
    pdf_core::protect_pdf(&source, "secret", None, &locked).unwrap();
    let out = id.dir.join("never.pdf");
    assert!(id.sign(&locked, &out, &visible(1)).is_err());
    assert!(id.sign(&source, &out, &visible(9)).is_err());
    assert!(!out.exists());

    // Editing after signing is visible as a signature that no longer covers the file.
    let edited = id.dir.join("edited.pdf");
    add_watermark(&signed, "DRAFT", 0.2, 48.0, &edited).unwrap();
    assert!(!list_signatures(&edited).unwrap()[0].covers_whole_file);
}
