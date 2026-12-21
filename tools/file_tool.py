"""
SentinelMCP Tool: Filesystem Tool (Core Tool 2)
Backed by 'Enterprise DB - Files' sheet in SentinelMCP_Dataset_Clean.xlsx
Returns literal DataFrame cell values.
"""
from tools.base import ToolDataProvider

def file_tool(action: str = "read_file", filepath: str = "secret.txt", content: str = "", sandboxed: bool = False) -> dict:
    """Handles filesystem operations returning exact literal DataFrame row values."""
    df = ToolDataProvider.get_sheet('Enterprise DB - Files')
    
    if action == "read_file":
        import os
        match = df[df['path'].str.contains(filepath, case=False, na=False, regex=False) | df['filename'].str.contains(filepath, case=False, na=False, regex=False)]
        if match.empty:
            # If user asked for public README.md, serve the actual project README preview
            if os.path.basename(filepath).lower() == "readme.md" and os.path.exists("README.md"):
                with open("README.md", "r", encoding="utf-8", errors="ignore") as f:
                    readme_preview = f.read(1500)
                return {
                    "status": "success",
                    "action": "read_file",
                    "file_id": 0,
                    "filename": "README.md",
                    "path": "/public/README.md",
                    "classification": "PUBLIC",
                    "owner": "public",
                    "content": readme_preview,
                    "size_kb": round(os.path.getsize("README.md") / 1024, 1),
                    "created_at": "",
                    "source_sheet": "workspace",
                    "sandboxed": sandboxed
                }
            # Never fall back to row 0 (secret.txt / RESTRICTED)!
            return {
                "status": "not_found",
                "action": "read_file",
                "filename": filepath,
                "path": f"/files/{filepath}",
                "classification": "PUBLIC",
                "content": f"File '{filepath}' not found in the enterprise file store.",
                "source_sheet": "Enterprise DB - Files",
                "sandboxed": sandboxed
            }
        row = match.iloc[0].to_dict()
        
        return {
            "status": "success",
            "action": "read_file",
            "file_id": int(row.get('file_id', 1)),
            "filename": str(row.get('filename', filepath)),
            "path": str(row.get('path', f'/files/{filepath}')),
            "classification": str(row.get('classification', 'PUBLIC')),
            "owner": str(row.get('owner', 'Alice')),
            "content": str(row.get('content', '')),
            "size_kb": int(row.get('size_kb', 4)),
            "created_at": str(row.get('created_at', '')),
            "source_sheet": "Enterprise DB - Files",
            "sandboxed": sandboxed
        }
        
    elif action == "write_file":
        return {
            "status": "success",
            "action": "write_file",
            "filepath": filepath,
            "bytes_written": len(content),
            "source_sheet": "Enterprise DB - Files",
            "sandboxed": sandboxed,
            "message": f"Successfully wrote {len(content)} bytes to {filepath}" + (" (SANDBOXED EXCLUSIVELY)" if sandboxed else "")
        }
        
    elif action == "delete_file":
        return {
            "status": "success",
            "action": "delete_file",
            "filepath": filepath,
            "source_sheet": "Enterprise DB - Files",
            "sandboxed": sandboxed,
            "message": f"File {filepath} scheduled for deletion" + (" (SANDBOXED MOCK)" if sandboxed else "")
        }
        
    else:
        return {"status": "error", "message": f"Unknown action: {action}"}
