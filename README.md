# **SOC LOG INVESTIGATOR**



##### COMP H2702 Scripting for Cybersecurity - Individual Project

##### Scenario A - Security Log Investigation



##### AUTHOR: A00033678 | Illia Fedorchuk

&#x09;



### What it does?

The main aim of this program is to create a log investigator that reaches into supplied files to seek suspicious activities and rank them based on their affect, so people will know what to work around.



It reads the firewall log and the authentication log,skips any broken lines and saves a report at the end as: txt, json and csv. It is build as barely anyone wants to read 1000+ log lines by hand, where this program just gives short list of IPs to check first while providing the evidence for each.



### Requirements:



Python 3.8 or newer.
ONLY the standard library is used, so nothing needed to be installed.
---



### How to run it:

Open a terminal in the project folder and run:

&#x09;python main.py

OR you can use any of the language editor that has python e.g. PyCharm where u can hit right click on main.py and press RUN.



The report is printed in the terminal and saved into the output folder. Adding --no-save only prints it, and python main.py --help shows all the options

IT IS FOR USE SPECIFICALLY IN TERMINAL.



To see how it handles bad input, it can be run on the broken test files.





### OPTIONS:

Most options are thresholds for the detection rules. The defaults work on the given logs, so they dont need changing.



\--firewall (data/firewall.log) - the firewall log to read

\--auth (data/authentication.log) - the authentication log to read

\--watchlist (data/suspicious\_ips.txt) - list of suspicious IPs, this one is optional

\--output (output/) - where the reports get saved



\--top (default: 5) - how many items show up in each top list

\--brute-force (default: 10) - failed logins on one account before it counts as brute force

\--spray-users (default: 3) - how many accounts one IP has to fail on to count as password spraying

\--spray-failures (default: 10) - total failed logins needed for password spraying

\--scan-ports (default: 10) - different ports before it counts as a port scan

\--success-after (default: 5) - failed logins before a successful login looks suspicious

\--success-window (default: 60) - max minutes between attempts for them to count as one attack

\--blocked (default: 20) - blocked connections before an IP gets flagged

\--no-save (default: off) - only prints the report, nothing gets saved



### FILES:

The reason for splitting the program was mainly because I wanted it to look clean and steady, so each file does one job.



main.py - starts the program and runs the steps in order

parsers.py - reads the files and checks every line

analysis.py - does the counting (events, allowed/blocked, top IPs, users, ports)

detectors.py - the rules that look for attacks

scoring.py - gives each IP a score and a level

report.py - builds the report and saves it

data/ - the logs and the watchlist that were supplied

tests/ - the tests and two broken log files

output/ - where the reports end up



The hardest part was mainly debugging. I made the program from scratch and in the end some parts were contradicting each other and refusing to work the way I was planning it in my head. The easiest part was probably making the logic of the program.



#### Looks for:



Brute force (lots of failed logins on one account), password spraying (failed logins across several accounts), port scans, IPs that keep getting blocked, and IPs that were blocked a lot but then got through. It also checks for a successful login straight after a run of failed ones, which usually means a password was guessed. IPs from the watchlist get flagged if they show up, and even more if they manage to log in.





The score is ONLY there to help decide what to look at first, it doesn't prove an IP is malicious.Each finding adds points to the IP with maximum of 100,so if someone logged in after a lot of failed attempts the IP is CRITICAL, otherwise HIGH is 45 or more, MEDIUM is 20 to 44 and LOW is under 20. CRITICAL depends on an actual login, because lots of small findings added together shouldn't count as a break-in when nobody got in.



#### Results on the logs that were given:

I found the most interesting part was doing the rankings, to tell people which IP addresses and activities are the most malicious across the different sources. Basically telling them "you should consider changing this, as it can affect your app/business".



The firewall log had roughly \~892 valid lines and the authentication log had \~514 (12 broken lines skipped in total). The most serious one was 203.0.113.77. It failed to log in as admin 17 times in 48 minutes and then got in at 14:51, after already getting two connections through the firewall



##### Output:

Three files get saved in the output folder:

1. report.txt - the same report as in the terminal
2. investigation.json - all the data, including every skipped line and why it was skipped
3. findings.csv - one row per IP, can be opened in Excel



### Error handling:



Broken lines DON'T stop the program, they just get skipped and the reason is noted. If most of a file is broken there's a warning, since it's probably the wrong file. A missing log file stops the program with a clear error instead of crashing, but a missing watchlist is only a warning (the program still works without it). Bad option values like --top 0 are rejected, and if the reports can't be saved it says so.



### LIMITATIONS OF THE PROGRAM:

* The rules use fixed thresholds, so a slower or smaller attack could be missed
* A login after a few failed attempts could also just be someone who remembered their password.
* Only the success after failures rule looks at time, the other rules count over the whole log.





Lowering --blocked to 5 starts flagging normal internal machines. Account lockouts are shown next to the IP in the log, but the log doesn't say what caused them.



### Future improvements?

I would have liked to add some more code to divide it even further, by splitting the activity into different times and days so everything goes in order.

