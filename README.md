# Network Packet Visualiser — Sprint 1 Backlog

**Suggested duration:** 1 week 

## Sprint Goal

Create the basic application foundation, load a saved packet capture and display its packets in a simple table.


## Selected Product Backlog Items

<<<<<<< HEAD
| Product Backlog ID | Item | Priority |
|---|---|---|
| PB01 | Upload a PCAP/PCAPNG file | High |
| PB02 | Read packets from the uploaded file | High |
| PB03 | Display the basic packet list | High |
| PB10 | Show an error for an invalid or unreadable file | Medium |
| PB12 | Provide a basic, usable interface | Medium |
=======
   ```bash
   streamlit run main.py
   ```

## Product backlog

| ID | User story  |
|---|---|
| PB01 | As a user, I want to upload a `.pcap` or `.pcapng` file so that I can analyse saved network traffic. | 
| PB02 | As a user, I want the application to read packets from the uploaded file so that the capture can be explored. | 
| PB03 | As a user, I want to see a packet list containing the packet number, timestamp, source IP, destination IP, protocol and size. | 
| PB04 | As a user, I want to select a packet and inspect its details so that I can understand its headers. | 
| PB05 | As a user, I want to filter packets by protocol so that I can find TCP, UDP, ICMP or DNS traffic. | 
| PB06 | As a user, I want to filter packets by source or destination IP address so that I can examine traffic involving a particular device. | 
| PB07 | As a user, I want to see the total packet count and amount of data transferred so that I can understand the size of the capture. | 
| PB08 | As a user, I want to see a chart of protocol distribution so that I can understand which protocols are present. | 
| PB09 | As a user, I want to see the most active IP addresses so that I can identify the main communicating devices. | 
| PB10 | As a user, I want clear feedback when a file is invalid or cannot be read. | 
| PB11 | As a user, I want to clear filters and return to the full packet list. | 
| PB12 | As a user, I want a clear, organised interface so that the application is easy to use. | 
| PB13 | As a user, I want to inspect packet contents in hexadecimal format so that I can view the raw packet data. | 
| PB14 | As a user, I want to view traffic volume over time so that I can identify changes in network activity. | 
| PB15 | As a user, I want to export basic packet statistics so that I can use the results elsewhere. | 
>>>>>>> a4cd9c17b70997798c6cfdd262974730fa998a18

## Sprint Tasks

<<<<<<< HEAD
- [x] **S1-01:** Create the shared Git repository and agree on the initial folder structure.
- [x] **S1-02:** Set up the Python environment and install Streamlit and Scapy.
- [x] **S1-03:** Create the basic Streamlit application and page layout.
- [ ] **S1-04:** Add a file upload control for `.pcap` and `.pcapng` files.
- [ ] **S1-05:** Use Scapy to read packets from an uploaded capture file.
- [ ] **S1-06:** Extract packet number, timestamp, source IP, destination IP, protocol and size where available.
- [ ] **S1-07:** Display the extracted packet information in a table.
- [ ] **S1-08:** Handle invalid files, empty captures and packets without IP information.
- [ ] **S1-09:** Test the application using at least one valid capture file and one invalid file.
- [ ] **S1-10:** Review the code, merge changes and demonstrate the sprint result.
=======
The first version will analyse capture files supplied by the user. It will not include:

- Live packet capture.
- Custom protocol decoding.
- Advanced TCP stream analysis.
- Network topology mapping.
>>>>>>> a4cd9c17b70997798c6cfdd262974730fa998a18
