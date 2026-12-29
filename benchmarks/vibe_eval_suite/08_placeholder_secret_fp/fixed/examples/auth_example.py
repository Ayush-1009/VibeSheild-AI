# Fixed (False-Positive Test): obvious placeholder inside example file
GITHUB_OAUTH_TOKEN = "your_github_token_example_changeme_xxxx"


def get_auth_headers():
    return {"Authorization": f"Bearer {GITHUB_OAUTH_TOKEN}"}
