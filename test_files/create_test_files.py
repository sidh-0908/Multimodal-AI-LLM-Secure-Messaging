from docx import Document
from openpyxl import Workbook
from pptx import Presentation

# DOCX
doc = Document()
doc.add_heading("Security Test Document", level=1)
doc.add_paragraph(
    "Your account requires verification. "
    "Please review this message."
)
doc.save("test_files/test_document.docx")

# Excel
wb = Workbook()
ws = wb.active
ws.title = "Security Test"
ws["A1"] = "Message"
ws["B1"] = "Verify your account"
ws["A2"] = "Risk"
ws["B2"] = "Suspicious"
wb.save("test_files/test_spreadsheet.xlsx")

# PowerPoint
prs = Presentation()
slide = prs.slides.add_slide(prs.slide_layouts[1])
slide.shapes.title.text = "Security Test"
slide.placeholders[1].text = (
    "Verify your account immediately"
)
prs.save("test_files/test_presentation.pptx")

print("Test files created successfully.")