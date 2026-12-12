"""Use the shared original mark at each required Chromium icon size."""
from pathlib import Path
from shutil import copyfile
root=Path(__file__).resolve().parents[2]
for size in (16,32,48,128):
 copyfile(root/"public"/"brand"/f"{size}.png",root/"build"/"extension"/"icons"/f"{size}.png")
