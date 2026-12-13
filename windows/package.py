"""Build a per-user x64 MSI with Windows Installer. Requires Windows CPython 3.12."""

import msilib as m
import os
import tempfile
from msilib import schema, sequence
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

VERSION = "1.4.1"
PRODUCT = "{D8136AC6-A3C1-4C7B-9A17-690614E262F7}"
# Same upgrade family, new product and component IDs for the renamed install directory.
UPGRADE = "{46504376-A4F5-48D1-91B9-193EBEE355BE}"
COMPONENT = "{797C3D1E-1AD4-488D-BE92-67279EBE76A9}"
FILES = {
    "AppExe": "IWID-Input-Security.exe",
    "QRCode": "QRCoder.dll",
    "QRLicense": "QRCoder-LICENSE.txt",
    "License": "IWID-LICENSE.txt",
}
NAME = f"IWID-Input-Security-Windows-{VERSION}"


def dialogs(db):
    m.add_data(db, "TextStyle", [("Normal", "Segoe UI", 10, 0, 0), ("Title", "Segoe UI", 14, 0, 1)])
    for name, title, body, action, answer in [
        (
            "Welcome",
            "Install IWID Input Security",
            (
                "Install for this Windows account and add a Start menu shortcut. "
                "You can remove the app in Settings. No protection settings will be changed."
            ),
            "Install",
            "Return",
        ),
        (
            "Done",
            "IWID Input Security is installed",
            (
                "Open IWID Input Security from the Start menu. "
                "Review apps or pair your phone to start a keyboard connection check."
            ),
            "Finish",
            "Return",
        ),
        (
            "Failed",
            "Installation was interrupted",
            "Setup did not finish. Close IWID Input Security and try again.",
            "Close",
            "Return",
        ),
    ]:
        ask = name == "Welcome"
        dialog = m.Dialog(
            db,
            name,
            50,
            50,
            330,
            165,
            3,
            "IWID Input Security",
            "Go",
            "Go",
            "Cancel" if ask else "Go",
        )
        dialog.text("Title", 18, 16, 300, 32, 3, "{\\Title}" + title)
        dialog.text("Body", 18, 54, 290, 64, 3, body)
        button = dialog.pushbutton("Go", 231, 126, 78, 24, 3, action, "Cancel" if ask else "Go")
        button.event("EndDialog", answer)
        if ask:
            dialog.pushbutton("Cancel", 144, 126, 78, 24, 3, "Cancel", "Go").event(
                "EndDialog", "Exit"
            )
    m.add_data(
        db,
        "InstallUISequence",
        [
            ("CostInitialize", None, 800),
            ("FileCost", None, 900),
            ("CostFinalize", None, 1000),
            ("Welcome", "NOT Installed", 1200),
            ("ExecuteAction", None, 1300),
            ("Done", "NOT REMOVE", -1),
            ("Failed", None, -3),
        ],
    )


def installer():
    if not m.AMD64:
        raise RuntimeError("Use a Windows x64 Python 3.12 interpreter")
    db = m.init_database(
        "../" + NAME + ".msi", schema, "IWID Input Security", PRODUCT, VERSION, "IWID"
    )
    summary = db.GetSummaryInformation(4)
    summary.SetProperty(m.PID_PAGECOUNT, 500)
    summary.SetProperty(m.PID_WORDCOUNT, 10)
    summary.Persist()
    m.add_data(
        db,
        "Property",
        [
            ("UpgradeCode", UPGRADE),
            ("DefaultUIFont", "Normal"),
            ("INSTALLLEVEL", "1"),
            ("ARPNOMODIFY", "1"),
            ("ARPNOREPAIR", "1"),
            ("SecureCustomProperties", "PRIORPRODUCTS;LATERPRODUCTS"),
        ],
    )
    m.add_data(
        db,
        "Upgrade",
        [
            (UPGRADE, None, VERSION, None, 0, None, "PRIORPRODUCTS"),
            (UPGRADE, VERSION, None, None, 2, None, "LATERPRODUCTS"),
        ],
    )
    m.add_data(
        db,
        "LaunchCondition",
        [
            (
                "Installed OR NOT LATERPRODUCTS",
                "A newer version of IWID Input Security is already installed.",
            ),
            ("Installed OR VersionNT64 >= 603", "A supported 64-bit Windows release is required."),
        ],
    )
    m.add_data(
        db,
        "Directory",
        [
            ("TARGETDIR", None, "SourceDir"),
            ("LocalAppDataFolder", "TARGETDIR", "."),
            ("LocalPrograms", "LocalAppDataFolder", "Programs"),
            ("INSTALLDIR", "LocalPrograms", "IWIDIS|IWID Input Security"),
            ("ProgramMenuFolder", "TARGETDIR", "."),
        ],
    )
    m.add_data(db, "Feature", [("Main", None, "IWID Input Security", None, 1, 1, "INSTALLDIR", 0)])
    m.add_data(db, "Component", [("App", COMPONENT, "INSTALLDIR", 260, None, "Marker")])
    m.add_data(
        db, "Registry", [("Marker", 1, r"Software\IWID\InputSecurity", "Version", VERSION, "App")]
    )
    m.add_data(db, "FeatureComponents", [("Main", "App")])
    m.add_data(
        db,
        "Shortcut",
        [
            (
                "StartMenu",
                "ProgramMenuFolder",
                "IWIDIS|IWID Input Security",
                "App",
                "[#AppExe]",
                None,
                "IWID Input Security",
                None,
                None,
                None,
                1,
                "INSTALLDIR",
            ),
        ],
    )
    rows = []
    cabinet = []
    for i, (key, filename) in enumerate(FILES.items(), 1):
        short = ("IS" + str(i) + Path(filename).suffix).upper()
        rows.append(
            (
                key,
                "App",
                short + "|" + filename,
                Path(filename).stat().st_size,
                VERSION + ".0" if key == "AppExe" else None,
                None,
                512,
                i,
            )
        )
        cabinet.append((filename, key))
    m.add_data(db, "File", rows)
    m.add_data(db, "Media", [(1, len(rows), None, "#App.cab", None, None)])
    with tempfile.TemporaryDirectory() as temp:
        cab = str(Path(temp) / "App.cab")
        m.FCICreate(cab, cabinet)
        m.add_stream(db, "App.cab", cab)
    actions = {
        "CostInitialize",
        "FileCost",
        "CostFinalize",
        "InstallValidate",
        "InstallInitialize",
        "ProcessComponents",
        "UnpublishFeatures",
        "RemoveShortcuts",
        "RemoveFiles",
        "RemoveFolders",
        "InstallFiles",
        "CreateShortcuts",
        "WriteRegistryValues",
        "RemoveRegistryValues",
        "RegisterUser",
        "RegisterProduct",
        "PublishFeatures",
        "PublishProduct",
        "InstallFinalize",
        "FindRelatedProducts",
        "LaunchConditions",
    }
    table = [row for row in sequence.InstallExecuteSequence if row[0] in actions]
    table = [(k, c, 300 if k == "LaunchConditions" else n) for k, c, n in table]
    table.append(("RemoveExistingProducts", "PRIORPRODUCTS", 1510))
    m.add_data(db, "InstallExecuteSequence", table)
    m.add_data(
        db,
        "AdminExecuteSequence",
        [
            ("CostInitialize", None, 800),
            ("FileCost", None, 900),
            ("CostFinalize", None, 1000),
            ("InstallValidate", None, 1400),
            ("InstallInitialize", None, 1500),
            ("InstallAdminPackage", None, 3900),
            ("InstallFiles", None, 4000),
            ("InstallFinalize", None, 6600),
        ],
    )
    dialogs(db)
    db.Commit()
    db.Close()


if __name__ == "__main__":
    os.chdir(Path(__file__).resolve().parents[1] / "packages/windows")
    installer()
    with ZipFile("../" + NAME + "-portable.zip", "w", ZIP_DEFLATED) as archive:
        for item in FILES.values():
            archive.write(item)
    print("Built MSI and portable ZIP for IWID Input Security " + VERSION)
