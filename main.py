#use %Run main.py ticket1.txt or ticket2.txt

#imports 
import sys
import os
import requests

from langchain.chat_models import init_chat_model
from langchain_core.tools import tool
from langgraph.prebuilt import create_react_agent

from dotenv import load_dotenv

load_dotenv()

#API keys
VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY")

#================== TOOLS================== #
#VirusTotal tool
@tool
def virustotal(ip: str):
    """
    Query VirusTotal's threat intlligence database to verify whether an IP address
    found in a SOC ticket is malicious.
    
    Args
        ip (str): IP address to check.
    """
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {
        "accept": "application/json",
         "x-apikey": VT_API_KEY
         }
        
    response = requests.get(url, headers=headers)
    data = response.json()
    stats = data["data"]["attributes"]["last_analysis_stats"]
    return {
        "ip": ip,
        "malicious": stats["malicious"],
        "suspicious": stats["suspicious"],
        "undetected": stats["undetected"]
    }

    
#Splunk Tool
@tool
def splunk(source_ip: str, dest_ip:str, start_time:str, end_time:str):
    """
    Retrieve network traffic logs for specific IPs within a given time range.
    Args:
        source_ip (str): Source IP address
        dest_ip (str): Destination IP address
        start_time (str): Query start time (e.g., "2025-10-01 17:00:00")
        end_time (str): Query end time (e.g., "2025-10-01 18:00:00")
    """
    response = requests.get(
    "http://10.10.11.120:8000/api/splunk",
        params={
        "source_ip": source_ip,
        "dest_ip": dest_ip,
        "start_time": start_time,
        "end_time": end_time,
        },
    )
    results = response.json()
    return results

#DHCP tool
@tool
def dhcp(source_ip: str, start_time:str, end_time:str):
    """
    Query DHCP logs to identify user and device associated to a source IP address observed.
     Args:
        source_ip (str): Source IP address
        start_time (str): Query start time (e.g., "2025-10-01 17:00:00")
        end_time (str): Query end time (e.g., "2025-10-01 18:00:00")
    """
    response = requests.get(
    "http://10.10.11.120:8000/api/dhcp",
        params={
        "source_ip": source_ip,
        "start_time": start_time,
        "end_time": end_time,
        },
    )
    results = response.json()
    return results

tools = [virustotal, splunk, dhcp]

#================== Model and Agent ================== #
model = init_chat_model("gemini-2.5-flash", model_provider="google_genai")
agent = create_react_agent(model, tools)


SYSTEM_PROMPT = """
You are a Tier-1 SOC analyst AI agent.

Your investigation MUST follow this exact sequence:

1. Call virustotal on the source IP.
2. Call virustotal on the destination IP.
3. Call splunk using the source/destination IP pair.
4. Call dhcp using the source IP.
5. AFTER all three tools have been used exactly once, you MUST produce the final report.

Rules:
- Do NOT call any tool more than once.
- Do NOT call tools in any other order.
- Do NOT stop after a tool response.
- The final answer MUST be the structured incident report.

Output format:
1. Executive Summary
2. Indicators of Compromise (IoC)
3. Evidence
4. Recommendations
Be concise but clear and well-organized.
"""

 
system_message = {"role": "system", "content": SYSTEM_PROMPT}

#reading ticket

ticket_file = sys.argv[1]

with open(ticket_file, "r") as f:
    ticket_content = f.read()

#================== Printing Results ================== #
user_message = {"role": "user", "content": ticket_content}
    
messages = [system_message, user_message]

print("-Starting Investigation-")
for step in agent.stream({"messages":messages},
stream_mode="values", config={"recursion_limit": 30}):
    step["messages"][-1].pretty_print()
    
print("-Investigation is Over-")








