Security Log Analyzer
A Python-based Security Log Analyzer with a modern GUI built using ttkbootstrap. This application helps analyze log files, identify failed login attempts, summarize log severity levels, and detect frequently occurring IP addresses.

Features
- Analyze `.log` and `.txt` files
- Count INFO, WARNING, and ERROR log entries
- Detect failed login attempts
- Extract and count IP addresses
- Modern dashboard using ttkbootstrap
- CSV/PDF report support
- Simple and easy-to-use interface

Technologies Used
- Python 3
- ttkbootstrap
- Tkinter
- Regular Expressions (re)
- Collections (Counter)

Project Structure
Security-Log-Analyzer/
│
├── app.py
├── analyzer.py
├── report.py
├── sample.log
├── requirements.txt
├── README.md
├── LICENSE
├── .gitignore

Installation
Clone the repository:
```bash
git clone https://github.com/ritika26-eng/Security-Log-Analyzer.git
```
Install dependencies:
```bash
pip install -r requirements.txt
```
Run the application:
```bash
python app.py
```

Sample Features
- Log Summary
- Failed Login Detection
- IP Address Analysis
- Professional Dashboard
- Security Report Generation

Future Improvements
- Live log monitoring
- Threat score visualization
- SIEM integration
- Email alert notifications

License
This project is licensed under the MIT License.