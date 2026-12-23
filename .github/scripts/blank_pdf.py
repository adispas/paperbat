"""Write a one-page A4 PDF: blank_pdf.py OUT"""
import sys

from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.writer import PageObject, PdfFileWriter

w = PdfFileWriter()
contents = w.add_object(generic.StreamObject(stream_data=b""))
w.insert_page(PageObject(contents=contents, media_box=generic.ArrayObject(
    generic.NumberObject(n) for n in (0, 0, 595, 842))))
with open(sys.argv[1], "wb") as f:
    w.write(f)
