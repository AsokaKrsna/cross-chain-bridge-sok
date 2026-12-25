"""Build study.xlsx, a reader-friendly view of the data tables.

How to run:   python scripts/reproduce.py        (first, so that results/ is up to date)
              python scripts/build_workbook.py
Needs:        openpyxl (pip install openpyxl)

The workbook is only a view. Every sheet is copied from a CSV file in data/ or results/, and the script checks
afterwards that every cell in the workbook equals the CSV cell it came from. Edit the CSV files, never the workbook.
"""
import csv
import re
import zipfile
from datetime import datetime
from pathlib import Path

from openpyxl import Workbook, load_workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "study.xlsx"

# (sheet name, CSV file)
SHEETS = [
    ("Collection_Flow", "data/collection_flow.csv"),
    ("LLM_Screening", "data/llm_screening.csv"),
    ("Candidates", "data/candidates.csv"),
    ("Attack_Records", "data/attack_records.csv"),
    ("Disclosure_Records", "data/disclosure_records.csv"),
    ("Taxonomy", "data/taxonomy.csv"),
    ("CWE_Mapping", "data/cwe_mapping.csv"),
    ("Literature_Screening", "data/literature_screening.csv"),
    ("Defense_Records", "data/defense_records.csv"),
    ("Technique_Mapping", "results/technique_mapping.csv"),
    ("Design_Trust_Assumptions", "results/design_trust_assumptions.csv"),
    ("Reviewer_Agreement", "data/reviewer_agreement.csv"),
    ("Catalog_Comparison", "data/catalog_comparison.csv"),
    ("Evidence", "data/evidence.csv"),
]

# Column groups: in the workbook, these columns sit under a shared heading and drop the prefix from their name.
GROUPS = [("Reviewer1_", "Reviewer 1"), ("Reviewer2_", "Reviewer 2"), ("Final_", "Final"),
          ("LLM1_", "LLM verdicts"), ("LLM2_", "LLM verdicts"), ("LLM3_", "LLM verdicts")]


def heading(column):
    """(group heading, column name shown in the workbook) for a CSV column."""
    for prefix, group in GROUPS:
        if column.startswith(prefix):
            if group == "LLM verdicts":
                return group, column.replace("_verdict", "")
            name = column[len(prefix):]
            return group, name[0].upper() + name[1:]
    return "", column


# Columns written as numbers; every other cell is written as text, so dates and IDs keep their exact form.
NUMBER_COLUMNS = {"Recorded_loss_USD", "Loss_in_catalog_USD", "Input_count", "Output_count",
                  "Removed_count"}
# Long text columns that wrap inside a wider cell.
WIDE_COLUMNS = {"Classification_rationale", "Exclusion_rationale", "Decision_rationale", "Inclusion_criteria", "Distinguishing_criteria",
                "Title", "Report_title", "Method", "Original_URL", "Archive_URL", "Publication_URL"}

HEADER_FONT = Font(bold=True)
HEADER_FILL = PatternFill("solid", fgColor="DDE3EA")


def read_csv(relative_path):
    with open(ROOT / relative_path, encoding="utf-8", newline="") as f:
        return list(csv.reader(f))


def cell_value(column, text):
    if column in NUMBER_COLUMNS and text != "":
        number = float(text)
        return int(number) if number.is_integer() else number
    return text


def header_rows(header):
    """One header row, or two when some columns sit under a group heading."""
    groups = [heading(column)[0] for column in header]
    names = [heading(column)[1] for column in header]
    return [groups, names] if any(groups) else [names]


def add_sheet(workbook, name, rows):
    sheet = workbook.create_sheet(name)
    header = rows[0]
    headers = header_rows(header)
    for row in headers:
        sheet.append(row)
    for row in rows[1:]:
        sheet.append([cell_value(column, text) for column, text in zip(header, row)])
    if len(headers) == 2:  # merge each run of the same group heading
        start = 1
        for index in range(2, len(header) + 2):
            if index > len(header) or headers[0][index - 1] != headers[0][start - 1]:
                if headers[0][start - 1] and index - 1 > start:
                    sheet.merge_cells(start_row=1, start_column=start, end_row=1, end_column=index - 1)
                start = index
    for index, column in enumerate(header, 1):
        letter = get_column_letter(index)
        for r in range(1, len(headers) + 1):
            cell = sheet.cell(row=r, column=index)
            cell.font = HEADER_FONT
            cell.fill = HEADER_FILL
            cell.alignment = Alignment(horizontal="center") if r < len(headers) else Alignment()
        longest = max(len(str(r[index - 1])) for r in rows[:300])
        if column in WIDE_COLUMNS:
            sheet.column_dimensions[letter].width = 60
            for c in sheet[letter][len(headers):]:
                c.alignment = Alignment(wrap_text=True, vertical="top")
        else:
            sheet.column_dimensions[letter].width = min(max(len(column), longest) + 2, 40)
        for c in sheet[letter][len(headers):]:
            if column not in NUMBER_COLUMNS:
                c.number_format = "@"  # text
            elif column.endswith("_USD"):
                c.number_format = "#,##0"  # US dollars with thousands separators
    first_data_row = len(headers) + 1
    sheet.freeze_panes = f"B{first_data_row}"  # header rows and identifier column stay visible
    sheet.auto_filter.ref = f"A{len(headers)}:{get_column_letter(len(header))}{sheet.max_row}"


def build():
    workbook = Workbook()
    default_sheet = workbook.active
    for name, path in SHEETS:
        add_sheet(workbook, name, read_csv(path))
    workbook.remove(default_sheet)

    # Set neutral workbook metadata.
    props = workbook.properties
    props.creator = "Anonymous"
    props.lastModifiedBy = "Anonymous"
    props.title = "Cross-chain bridge attack study: data"
    props.subject = props.description = props.keywords = props.category = None
    props.created = props.modified = datetime(2026, 1, 1)  # fixed date: the file records no build time
    workbook.save(OUTPUT)
    neutral_metadata(OUTPUT)


def neutral_metadata(path):
    """openpyxl stamps the save time into the file; replace it with the release date, so no build time is recorded."""
    with zipfile.ZipFile(path) as z:
        entries = [(name, z.read(name)) for name in z.namelist()]
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            if name == "docProps/core.xml":
                data = re.sub(rb"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", b"2026-01-01T00:00:00Z", data)
            z.writestr(zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0)), data, zipfile.ZIP_DEFLATED)


def check():
    """Every workbook cell must equal the CSV cell it came from."""
    workbook = load_workbook(OUTPUT, read_only=True)
    problems = 0
    for name, path in SHEETS:
        rows = read_csv(path)
        header = rows[0]
        headers = header_rows(header)
        sheet_rows = list(workbook[name].iter_rows(values_only=True))
        expected_rows = headers + rows[1:]
        if len(sheet_rows) != len(expected_rows):
            print(f"{name}: {len(sheet_rows)} rows in the workbook, {len(rows)} in {path}")
            problems += 1
            continue
        for row_number, (csv_row, xlsx_row) in enumerate(zip(expected_rows, sheet_rows)):
            for column, text, value in zip(header, csv_row, xlsx_row):
                expected = text if row_number < len(headers) else cell_value(column, text)
                if row_number == 0 and len(headers) == 2 and value is None:
                    value = text  # merged heading cells after the first read as empty
                if (value if value is not None else "") != expected:
                    print(f"{name} row {row_number + 1} {column}: workbook '{value}', CSV '{text}'")
                    problems += 1
    return problems


if __name__ == "__main__":
    build()
    problems = check()
    print(f"Wrote {OUTPUT.name}: {len(SHEETS)} sheets;", "every cell equals its CSV cell" if not problems else f"{problems} differences")
