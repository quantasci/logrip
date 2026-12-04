<img src="https://github.com/quantasci/logrip/blob/main/assets/logrip_banner.png" />

## Logrip
Defend against AI crawlers & bots with server log analysis.<br>

Presented at Blackhat USA 2025, this is the official repository for:<br>
<a href="https://www.blackhat.com/us-25/briefings/schedule/#protecting-small-organizations-in-the-era-of-ai-bots-45666">Protecting Small Organizations in the Era of AI Bots, R. Hoetzlein, 2025</a><br>

Manual: <a href="https://github.com/quantasci/logrip/blob/main/docs/logrip_manual.pdf">Logrip Manual ver 1</a>

## How to Build
**Updated Nov 2025**<br>
Build with cmake is now simpler and faster.<br>
Libmin dependent code is directly compiled into the project (no shared or static libs).<br>
Steps:<br>
1. Clone this logrip repo<br>
2. Clone <a href="https://github.com/ramakarl/libmin">libmin</a> as a sibling folder<br>
<pre>
\codes
 ├── \logrip
 └── \libmin
</pre>
3. Run cmake or cmake-gui on the logrip cmake.<br>

See <a href="https://github.com/ramakarl/libmin">libmin</a> for more details.

### Running Logrip
Running logrip requires two arguments as input:<br>
```
> logrip {access_log} {config_file.conf}
```
The access_log must be either .txt or .log<br>
The config_file must be .conf<br>
An example log and config file are provided.<br>
After installation you can quickly test logrip by doing: ./run.sh<br>

### Install the Blocklist
On Linux/Ubuntu systems:<br>
1. Inspect the output blocklist.txt for logrip<br>
2. BE SURE that you find you own external IP and remove it from the list! This is not yet done automatically.<br>
3. Run the script:> ./block_ips.sh<br>
This will look for blocklist.txt as the list of IPs and setup a LOGRIP filter on nftables.<br>
4. The script will report status. Follow up commands:<br>
Clear old logs: > sudo truncate -s 0 /var/log/syslog<br>
Examine logs: > sudo grep LOGRIP /var/log/syslog<br>
Real-time monitor: > sudo tail -f /var/log/syslog<br>
This will show you what was recently blocked. The default behavior is log and drop.<br>
5. For any blocked IPs, you can visit abuseipdb.com or ipinfo.com to get more information on a particular IP.<br>

### Generating logs
Logrip takes a historic server access log as input.<br>
To generate these you would typically use journalctl, or others server tools that output logs.<br>
Here are examples of how to generate logs for apache2 or ruby-on-rails.<br>
How to generate Apache2 logs:<br>
```
> cd /var/log/apache2
> ls -l -a
> zcat access.log.*.gz > apache.log
> cat access.log.1 access.log >> apache.log
```
Now run logrip with the apache.log input file along with the apache2.conf config file.<br>

How to generate Ruby-on-Rails logs:
```
> journalctl | grep {project} | grep 'Started GET' > ruby.log
```
Now run logrip with the ruby.log input file along with the ruby.conf config file.<br>

### Config File & Policy Settings
A config file (.conf) controls the log parsing and the policy settings for blocking.
One would typically use, copy or modify an existing .conf file provided in /assets and then customize.<br>
The full list of config settingscan be found in the manual here:<br>
Manual: <a href="https://github.com/quantasci/logrip/blob/main/docs/logrip_manual.pdf">Logrip Manual ver 1.0</a>

### License
Copyright (c) Quanta Sciences, 2024-2025<br>
Rama Karl Hoetzlein, https://ramakarl.com<br>
<br>
Apache 2.0 License<br>
https://www.apache.org/licenses/LICENSE-2.0.txt
