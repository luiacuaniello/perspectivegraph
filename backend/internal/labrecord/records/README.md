# Lab records

One JSON file per lab, written by the lab itself at the end of a run through
`scripts/lab-record.py`. Most run on a real AWS account with AWS as the referee
(`make public-access-lab-aws`, `make entrypoints-lab-aws`, `make boundary-lab-aws`,
`make terraform-lab-aws`), and keep AWS's answer in `aws`. A lab another referee settles -
a benchmark someone else built, such as `make kubehound-lab` - names it in `authority` and
keeps its answers in `answer`, so nothing reads them as AWS's. Each holds, for every check,
the question, where the referee's answer came from, what the referee answered, what the
engine said, and whether they agreed - with the date, where it ran and the engine version
the run was made with.

They are built into the binary (`internal/labrecord`) and shown on the dashboard's Accuracy
page, so an instance shows how the engine's rules were checked, and with which version: a
record can be older than the instance. The script writes none for an engine with uncommitted
changes: commit them first, then run the lab. Commit a record
only from a run you are willing to stand behind; a record with a disagreement is still a
record, and the page shows it as one. A record must never carry an AWS account ID: the
loader refuses a file with a twelve-digit number in it.
