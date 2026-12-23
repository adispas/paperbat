"""Fail unless the PDF's last signature is intact and trusted: validate_signature.py PDF ROOT_CERT"""
import sys

from pyhanko.keys import load_cert_from_pemder
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko_certvalidator import ValidationContext

context = ValidationContext(
    trust_roots=[load_cert_from_pemder(sys.argv[2])], allow_fetching=False
)
with open(sys.argv[1], "rb") as f:
    signature = PdfFileReader(f).embedded_signatures[-1]
    status = validate_pdf_signature(signature, context)
    print(status.summary())
    sys.exit(0 if status.bottom_line else 1)
