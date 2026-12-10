import os
from datetime import datetime
import pandas as pd
from reportlab.lib.pagesizes import landscape, letter
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib import colors

class ReportGenerator:
    def __init__(self, report_dir="Reports"):
        self.report_dir = report_dir
        os.makedirs(self.report_dir, exist_ok=True)

    def export_csv(self, records, timestamp):
        csv_path = os.path.join(self.report_dir, f"recoshield_report_{timestamp}.csv")
        df = pd.DataFrame(records)
        df.to_csv(csv_path, index=False)
        return csv_path

    def export_pdf(self, records, session_info, timestamp):
        pdf_path = os.path.join(self.report_dir, f"recoshield_report_{timestamp}.pdf")
        doc = SimpleDocTemplate(pdf_path, pagesize=landscape(letter))
        styles = getSampleStyleSheet()
        elements = []

        elements.append(Paragraph("<b>RecoShield - Digital Forensic Recovery Report</b>", styles["Title"]))
        elements.append(Spacer(1, 10))
        elements.append(Paragraph(f"<b>Image File:</b> {session_info['image_name']}", styles["Normal"]))
        elements.append(Paragraph(f"<b>Detected Filesystem:</b> {session_info['filesystem']}", styles["Normal"]))
        elements.append(Paragraph(f"<b>Recovery Method:</b> {session_info['method']}", styles["Normal"]))
        elements.append(Paragraph(f"<b>Generated At:</b> {session_info['timestamp']}", styles["Normal"]))
        elements.append(Paragraph(f"<b>Total Files Recovered:</b> {len(records)}", styles["Normal"]))
        elements.append(Spacer(1, 14))

        headers = ["File Name", "Type", "Size (B)", "Method", "SHA-256 Hash", "Hash Check"]
        table_data = [headers]

        for r in records:
            table_data.append([
                Paragraph(str(r["File Name"]), styles["BodyText"]),
                str(r["File Type"]),
                str(r["Size (Bytes)"]),
                Paragraph(str(r["Recovery Method"]), styles["BodyText"]),
                Paragraph(str(r["SHA-256 Hash"]), styles["BodyText"]),
                str(r.get("Hash Verification", "Not Provided")),
            ])

        table = Table(table_data, colWidths=[110, 45, 65, 120, 290, 80])
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f3a60")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f2f5f9")]),
        ]))
        elements.append(table)
        doc.build(elements)
        return pdf_path
