# Incident evidence package

Use `/incidents` (when integrated) to select the incident and create a ZIP for a police report. The archive contains only the evidence files explicitly attached to that incident, their SHA-256 hashes, and a plain-language timeline. Keep the original files and archive private; give them only to police or your configured response company. Do not post footage publicly.

Record the police Occurrence Book (OB) number in your incident notes after reporting. Include the device clock synchronization status and any known drift when handing over footage. To check integrity, recompute each SHA-256 digest and compare it to the value in `README.txt`; a matching digest shows the file has not changed since Aegis recorded that digest, but does not by itself prove when the recording happened or who created it. Preserve the original device and storage when practical and follow police instructions for chain of custody.
