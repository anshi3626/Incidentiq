\# Real data checklist



Real logs use karne se pehle ye poori karni hai. Kuch items code se hote hain, aur kuch insaan ko karne hain.



\## Legal aur permission (insaan ko karna hai)

\- \[ ] Logs ke malik se likhit permission hai.

\- \[ ] Organization ki data policy check ho chuki hai.

\- \[ ] Local privacy law (jaise India ka DPDP Act) ke hisaab se review hua hai.

\- \[ ] Legal ya compliance team ne approve kiya hai.



\## Data minimization (insaan ko karna hai)

\- \[ ] Sirf incident ke liye zaroori logs use kiye jaayenge.

\- \[ ] Time window choose ki gayi hai, poori history nahi.



\## Code wali safeguards

\- \[x] Usernames, hostnames, aur internal IPs pseudonymize hote hain (`PSEUDONYM\_KEY`).

\- \[x] `data/uploads` git mein commit nahi hota (`.gitignore`).

\- \[x] Live AI band hai, to real data kisi external API ko nahi jaata.



\## Storage aur access (insaan ko karna hai)

\- \[ ] `data\\incidentiq.db` ka access sirf authorized log ke paas hai.

\- \[ ] Disk encryption on hai (BitLocker ya similar).

\- \[ ] Retention period likha gaya hai: \_\_\_ din baad delete.

\- \[ ] `reports\\output` ke exports par bhi same rules lagu hain.



\## Accuracy (insaan ko karna hai)

\- \[ ] Synthetic data ki 100% accuracy real logs par same nahi maani jaayegi.

\- \[ ] Pehle chhote sample par manual validation hui hai.

\- \[ ] Severity-based triage real logs ki severity labels par calibrate hua hai.

\- \[ ] Har finding ko analyst ne verify kiya hai.



\## Sign-off

\- Owner: \_\_\_\_\_\_\_\_

\- Date: \_\_\_\_\_\_\_\_

\- Approved by: \_\_\_\_\_\_\_\_

