Project by Lewis Bride - A00040273

How the project works
-------------------
The python file takes in files with the names authentication.log, firewall.log, and suspicious_ips.txt, parses and cleans their data, before displaying them both in the shell and as a text file called investigation_summary.txt in the same directory.

DO NOT remove any files from this folder as the python script will throw back an error.

File Structure
--------------

|-authentication.log
|
|-firewall.log
|
|-README.md
|
|-suspicious_ips.txt
|
|-project.py
|
|-investigation_summary.txt (When the python file has been run)

Setup
------
Download from the repository or clone it to a local folder. Nothing else is needed other than the latest version of python.

How to run the file
-----------------
Change your directory to the project directory
(Usually cd Downloads if you just downloaded it)

Windows:

>python project.py

Linux:

$python3 project.py

Results
-----------
Results can be viewed in either the shell or in the newly created text file
