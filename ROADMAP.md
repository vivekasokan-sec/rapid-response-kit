# Roadmap

The next three versions stay inside the current boundary: public records in, local documents out. None of them add scanning, exploit code, or a second scoring model.

## 0.3.0

Refresh the cohort against a newer NVD, KEV, and EPSS snapshot and publish the new rates next to these ones. Do not change the weights or the band cuts to chase the new AUROC. The point of the refresh is to see whether the rates moved.

## 0.4.0

Let the operator attach a short exposure note, stored next to the integer they already type, and print that note in the checklist. The integer stays the only exposure input the score reads.

## 0.5.0

Accept an optional local inventory file, a list of package names the operator already has, and mark the matching checklist rows. The file is read from disk. The tool still does not discover the inventory.
