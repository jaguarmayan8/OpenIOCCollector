# Wazuh Integration

This folder contains the integration pieces between the daily IOC feed and the Wazuh Manager running on the Ubuntu lab box.

## Overview

- **Collector (Kali)**: Gathers IOCs daily and pushes them to the main repository
- **Wazuh Manager (Ubuntu)**: Pulls the daily CDB lists and applies the detection rules

## Current Integration Method

- `scripts/pull-ioc-lists.sh` runs on the manager from root's cron (daily, 14:30). It pulls the latest checksummed CDB lists and restarts the manager only when something changed.
- Rules in `rules/` match events against those lists.
- If a pull fails, the script logs `IOC_PULL_FAILURE`, which triggers rule 100290.

## Folder Contents

| Path       | Purpose                                    | Installs to               |
|------------|--------------------------------------------|---------------------------|
| `rules/`   | Custom Wazuh rules                         | `/var/ossec/etc/rules/`   |
| `lists/`   | CDB lists or processed IOC feeds           | `/var/ossec/etc/lists/`   |
| `scripts/` | `pull-ioc-lists.sh` (runs on the manager)  | `/usr/local/bin/`         |

## Install (on the Wazuh manager)

    sudo cp rules/*.xml /var/ossec/etc/rules/
    sudo chown wazuh:wazuh /var/ossec/etc/rules/*.xml
    sudo chmod 660 /var/ossec/etc/rules/*.xml
    sudo install -m 755 scripts/pull-ioc-lists.sh /usr/local/bin/
    sudo systemctl restart wazuh-manager

Cron entry (root crontab):

    30 14 * * * /usr/local/bin/pull-ioc-lists.sh >> /var/log/pull-ioc-lists.log 2>&1

## Notes

- The Wazuh Manager and Dashboard run on a dedicated Ubuntu VM
- This integration is intended for lab/practice use (detection engineering, rule tuning, and hunting)
- Future improvements may include automated ingestion via API or active response
