


# Threat Hunt Report: Unauthorized TOR Usage
- [Scenario Creation](https://github.com/StevePerchard/TOR-Scenario/blob/main/README.md)

## Platforms and Languages Leveraged
- Windows 11 Virtual Machines (Microsoft Azure)
- EDR Platform: Microsoft Defender for Endpoint
- Kusto Query Language (KQL)
- Tor Browser

##  Scenario

Management suspects that some employees may be using TOR browsers to bypass network security controls because recent network logs show unusual encrypted traffic patterns and connections to known TOR entry nodes. Additionally, there have been anonymous reports of employees discussing ways to access restricted sites during work hours. The goal is to detect any TOR usage and analyze related security incidents to mitigate potential risks. If any use of TOR is found, notify management.

### High-Level TOR-Related IoC Discovery Plan

- **Check `DeviceFileEvents`** for any `tor(.exe)` or `firefox(.exe)` file events.
- **Check `DeviceProcessEvents`** for any signs of installation or usage.
- **Check `DeviceNetworkEvents`** for any signs of outgoing connections over known TOR ports.

---

## Steps Taken

### 1. Searched the `DeviceFileEvents` Table

Searched for any file that had the string "tor" in it and discovered the user "sperchar" downloaded a TOR installer, did something that resulted in many TOR-related files being copied to the desktop, and the creation of a file called `tor shopping list.txt` on the desktop at . These events began at 2025-11-20T10:36:17.0848177Z.


**Query used to locate events:**
<img width="1149" height="677" alt="image" src="https://github.com/user-attachments/assets/1cec1275-3b8e-4c28-a114-2ed2de4e77b8" />

---

### 2. Searched the `DeviceProcessEvents` Table

Searched for any `ProcessCommandLine` that contained the string "tor-browser-windows-x86_64-portable-15.0.2.exe". Based on the logs returned, at 2025-11-20T10:41:51.9289085Z, AccountName sperchar on the "stevethreathunt device ran the file `tor-browser-windows-x86_64-portable-15.0.2.exe` from their Desktop folder, using a command that triggered a silent installation.

**Query used to locate event:**
<img width="1415" height="723" alt="image" src="https://github.com/user-attachments/assets/54d4dcf4-60a5-4718-a0e4-5e83a11d6207" />


---

### 3. Searched the `DeviceProcessEvents` Table for TOR Browser Execution

Searched for any indication that user sperchar actually opened the TOR browser. There was evidence that they did open it starting at 2025-11-20T10:49:28.2594697Z. There were several other instances of `firefox.exe` (TOR)  spawned afterwards.

**Query used to locate events:**
<img width="1462" height="721" alt="image" src="https://github.com/user-attachments/assets/1447d3fd-0770-4777-a925-49981e5a6721" />

---

### 4. Searched the `DeviceNetworkEvents` Table for TOR Network Connections

Searched for any indication the TOR browser was used to establish a connection using any of the known TOR ports. At 2025-11-20T10:49:26.0490767Z, an sperchar on the "stevethreathunt" device successfully established a connection to the remote IP address 84.19.176.161 on port `9001`. The connection was initiated by the process `tor.exe`, located in the folder c:\users\sperchar\desktop\tor browser\browser\torbrowser\tor\tor.exe. There were additional successful connections using ports 9150 & 443.

**Query used to locate events:**

<img width="1057" height="713" alt="image" src="https://github.com/user-attachments/assets/e6ff220b-654f-449f-9b25-a58c61fc988e" />

---

## Chronological Event Timeline 

1. File Download - Tor Browser Installer  
   * Timestamp: 20 Nov 2025 10:36:33 AM  
   * Event: User "sperchar" downloaded the official Tor Browser portable package from the Tor Project distribution server.  
   * Action: File download detected.  
   * File Name: tor-browser-windows-x86_64-portable-15.0.2.exe  
   * File Path: C:\Users\sperchar\Downloads\tor-browser-windows-x86_64-portable-15.0.2.exe  
   * Origin URL: https://dist.torproject.org/torbrowser/15.0.2/tor-browser-windows-x86_64-portable-15.0.2.exe  

2. File Move - Tor Browser Installer to Desktop  
   * Timestamp: 20 Nov 2025 10:37:38 AM  
   * Event: User "sperchar" moved or copied the Tor Browser installer to the Desktop.  
   * Action: File relocation detected.  
   * File Name: tor-browser-windows-x86_64-portable-15.0.2.exe  
   * File Path: C:\Users\sperchar\Desktop\tor-browser-windows-x86_64-portable-15.0.2.exe  

3. Process Execution - Tor Browser Silent Extraction/Installation  
   * Timestamp: 20 Nov 2025 10:41:51 AM  
   * Event: User "sperchar" executed the Tor Browser portable installer in silent mode, extracting the full Tor Browser bundle to the Desktop.  
   * Action: Process creation detected.  
   * Command Line: "tor-browser-windows-x86_64-portable-15.0.2.exe" /S  
   * File Path: C:\Users\sperchar\Desktop\tor-browser-windows-x86_64-portable-15.0.2.exe  

4. Network Connection - Tor Entry Node (First Circuit)  
   * Timestamp: 20 Nov 2025 10:49:26 AM  
   * Event: tor.exe established a connection to a Tor entry/guard node.  
   * Action: Outbound connection success via tor.exe.  
   * Remote IP: 84.19.176.161  
   * Remote Port: 9001  

5. Network Activity - Access to Suspicious Domain via Tor  
   * Timestamp: 20 Nov 2025 10:49:28 AM  
   * Event: tor.exe accessed a highly randomized domain typical of hidden services or dark-web markets.  
   * Action: Outbound HTTPS connection via Tor network.  
   * Remote URL: https://www.nzfkys4ip43n3h7uc.com  

6. Process Activity - Tor Browser Launch and Intensive Use  
   * Timestamp: 20 Nov 2025 10:49:28 AM – 11:59:17 AM  
   * Event: Tor Browser launched; dozens of firefox.exe content processes spawned over ~70 minutes, indicating prolonged browsing with many tabs open and full process-per-tab isolation.  
   * Action: Multiple process creations detected (normal Tor Browser behavior during heavy use).  
   * File Path: C:\Users\sperchar\Desktop\Tor Browser\Browser\firefox.exe  

7. Network Connection - Local SOCKS Proxy Usage  
   * Timestamp: 20 Nov 2025 10:50:15 AM & 11:07:07 AM (multiple additional occurrences)  
   * Event: Tor Browser (firefox.exe) repeatedly connected to the local Tor SOCKS proxy.  
   * Action: Localhost connection success.  
   * Destination: 127.0.0.1:9150  

8. Network Connection - Tor Node (Second Circuit)  
   * Timestamp: 20 Nov 2025 10:51:20 AM  
   * Event: tor.exe established connection to another Tor node.  
   * Action: Outbound connection success via tor.exe.  
   * Remote IP: 213.165.81.97  
   * Remote Port: 443  

9. Network Activity - Access to Second Suspicious Domain via Tor  
   * Timestamp: 20 Nov 2025 10:51:41 AM  
   * Event: tor.exe accessed a second highly randomized domain via the Tor network.  
   * Action: Outbound HTTPS connection via Tor network.  
   * Remote URL: https://www.pbgslbnml.com  

10. File Activity - Tor-Related Folder Access  
    * Timestamp: 20 Nov 2025 11:13:05 AM  
    * Event: User "sperchar" accessed a folder or item named "Tor Stuff".  
    * Action: Recent item access detected.  
    * Recent Item: Tor Stuff.lnk  

11. File Creation - Tor Shopping List  
    * Timestamp: 20 Nov 2025 11:13:53 AM – 11:14:40 AM  
    * Event: User "sperchar" created and subsequently edited a text file explicitly named "tor shopping list.txt" on the Desktop.  
    * Action: File creation and modification detected.  
    * File Name: tor shopping list.txt  
    * File Path: C:\Users\sperchar\Desktop\tor shopping list.txt  

### Summary of Activities
- User deliberately downloaded the official Tor Browser from torproject.org
- Installed/extracted it silently to the Desktop
- Successfully built multiple Tor circuits and used Tor Browser extensively for over an hour
- Accessed at least two highly suspicious, randomly-named domains over Tor (strong indicators of dark-web marketplace or hidden-service activity)
- Created and edited a file literally called “tor shopping list.txt”

### Key Takeaways
- The activity pattern is classic for intentional access to dark-web hidden services, most commonly associated with illicit marketplaces.
- The creation of a “tor shopping list.txt” file strongly suggests the user was researching or compiling items/services for purchase on dark-web markets (drugs, counterfeit documents, hacking tools, etc.).
- All observed behavior is consistent with a user who is comfortable with operational security and actively attempting to anonymize their browsing for potentially illegal purposes.
---

## Summary

The user "employee" on the "threat-hunt-lab" device initiated and completed the installation of the TOR browser. They proceeded to launch the browser, establish connections within the TOR network, and created various files related to TOR on their desktop, including a file named `tor-shopping-list.txt`. This sequence of activities indicates that the user actively installed, configured, and used the TOR browser, likely for anonymous browsing purposes, with possible documentation in the form of the "shopping list" file.

---

## Response Taken

TOR usage was confirmed on the endpoint `threat-hunt-lab` by the user `employee`. The device was isolated, and the user's direct manager was notified.

---# Threat-Hunting-Scenario-Unauthorised-TOR-Browser-Use-
