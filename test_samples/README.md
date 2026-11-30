# Test samples

Ready-made inputs for every analysis page, in three groups: **dangerous**, **suspicious** and **safe**.
Every file starts with a short note: the page to use, the expected result and what to do.
All samples are harmless: links are not opened, files contain only text and nothing is ever run.

| Folder | Page | How to use |
|---|---|---|
| `1_URL_Check` | URL Check | Copy one link at a time and press **Analyze URL**. Keep Deep scan off. |
| `2_Email_Analysis` | Email Analysis | Copy the text under the line, paste it and press **Analyze message**. |
| `3_Deepfake_Detection` | Deepfake Detection | Drop one image and press **Analyze media**. |
| `4_Ransomware_Detection/1_Text` | Ransomware Detection, tab *Text / ransom note* | Copy the text under the line and press **Analyze text**. |
| `4_Ransomware_Detection/2_Files` | Ransomware Detection, tab *Static file triage* | Upload one file and press **Run static triage**. |
| `5_Memory_Forensics` | Memory Forensics | Upload the CSV as it is and press **Analyze memory features**. |
| `6_Threat_Intelligence` | Threat Intelligence | Enter one indicator and press **Look up** (needs API keys). |

Expected results with the local AI switched off:

| Group | URL, Email, Ransomware, Memory | Deepfake |
|---|---|---|
| dangerous | High risk | High risk (the file says an AI tool made it) |
| suspicious | Medium risk | Low risk with an "edited" finding (editing alone does not prove a fake) |
| safe | Low risk | Unclassified, or Low with the local AI on |

Threat-intelligence answers come live from the providers, so they need API keys in `.env` and can change over time.
