"""Tools an admin can approve from the SOC, grouped the way people think about them.

The gateway matches tool calls by exact name, so ``name`` is the function name the
model (or the app that gives the model its tools) must use. Names follow the actions
in Microsoft Graph and common agent toolkits; an admin can still add any other name.
``effect`` says what the tool does with data, so the SOC can suggest alerting on
tools that send data out or change it.
"""

from typing import Dict, List

TOOL_CATEGORIES: List[Dict[str, str]] = [
    {"id": "web", "label": "Web", "icon": "globe"},
    {"id": "mail", "label": "Outlook email", "icon": "mail"},
    {"id": "calendar", "label": "Calendar", "icon": "calendar"},
    {"id": "teams", "label": "Teams chat", "icon": "chat"},
    {"id": "files", "label": "OneDrive and SharePoint files", "icon": "folder"},
    {"id": "documents", "label": "Word, Excel and PowerPoint", "icon": "document"},
    {"id": "people", "label": "People and directory", "icon": "people"},
    {"id": "images", "label": "Pictures", "icon": "image"},
    {"id": "data", "label": "Data and code", "icon": "code"},
]

# effect: "reads" (looks at data), "changes" (creates or edits data), "sends" (data leaves).
TOOL_CATALOG: List[Dict[str, str]] = [
    {"name": "web_search", "label": "Search the web", "category": "web", "effect": "reads",
     "description": "Looks up a search query and returns result snippets."},
    {"name": "web_fetch", "label": "Open a web page", "category": "web", "effect": "reads",
     "description": "Downloads the text of a web page the model names."},
    {"name": "outlook_list_messages", "label": "Read email", "category": "mail", "effect": "reads",
     "description": "Lists and reads messages in the user's mailbox."},
    {"name": "outlook_search_messages", "label": "Search email", "category": "mail", "effect": "reads",
     "description": "Searches the mailbox for words, people or dates."},
    {"name": "outlook_create_draft", "label": "Write an email draft", "category": "mail", "effect": "changes",
     "description": "Saves a draft in the mailbox without sending it."},
    {"name": "outlook_send_mail", "label": "Send email", "category": "mail", "effect": "sends",
     "description": "Sends an email from the user's account to anyone."},
    {"name": "calendar_list_events", "label": "Read calendar", "category": "calendar", "effect": "reads",
     "description": "Lists meetings and their details."},
    {"name": "calendar_create_event", "label": "Create a meeting", "category": "calendar", "effect": "sends",
     "description": "Creates a meeting and sends invitations."},
    {"name": "teams_list_messages", "label": "Read Teams chats", "category": "teams", "effect": "reads",
     "description": "Reads messages in chats and channels."},
    {"name": "teams_send_message", "label": "Send a Teams message", "category": "teams", "effect": "sends",
     "description": "Posts a message in a chat or channel."},
    {"name": "files_search", "label": "Search files", "category": "files", "effect": "reads",
     "description": "Searches OneDrive and SharePoint for files."},
    {"name": "files_read", "label": "Open a file", "category": "files", "effect": "reads",
     "description": "Reads the contents of a stored file."},
    {"name": "files_upload", "label": "Save a file", "category": "files", "effect": "changes",
     "description": "Creates or overwrites a file in OneDrive or SharePoint."},
    {"name": "files_share", "label": "Share a file", "category": "files", "effect": "sends",
     "description": "Creates a sharing link or gives someone access to a file."},
    {"name": "word_create_document", "label": "Create a Word document", "category": "documents", "effect": "changes",
     "description": "Writes a new Word document."},
    {"name": "excel_read_range", "label": "Read an Excel sheet", "category": "documents", "effect": "reads",
     "description": "Reads cells from a workbook."},
    {"name": "excel_write_range", "label": "Edit an Excel sheet", "category": "documents", "effect": "changes",
     "description": "Writes values or formulas into a workbook."},
    {"name": "powerpoint_create_presentation", "label": "Create a PowerPoint", "category": "documents",
     "effect": "changes", "description": "Builds a new slide deck."},
    {"name": "people_search", "label": "Look up people", "category": "people", "effect": "reads",
     "description": "Searches the company directory and contacts (names, emails, phone numbers)."},
    {"name": "user_get_profile", "label": "Read a person's profile", "category": "people", "effect": "reads",
     "description": "Reads one person's job title, manager, office and contact details."},
    {"name": "image_analyze", "label": "Describe a picture", "category": "images", "effect": "reads",
     "description": "Looks at an image and describes what is in it."},
    {"name": "image_extract_text", "label": "Read text in a picture", "category": "images", "effect": "reads",
     "description": "Reads printed or handwritten text from an image (OCR)."},
    {"name": "image_generate", "label": "Create a picture", "category": "images", "effect": "changes",
     "description": "Generates a new image from a description."},
    {"name": "csv_export", "label": "Create a CSV file", "category": "data", "effect": "changes",
     "description": "Writes rows of data into a CSV file for download."},
    {"name": "code_interpreter", "label": "Run code", "category": "data", "effect": "changes",
     "description": "Runs Python code in a sandbox and returns the output."},
]

CATALOG_BY_NAME = {tool["name"]: tool for tool in TOOL_CATALOG}
