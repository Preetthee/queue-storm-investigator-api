from pydantic import BaseModel, Field


class Settings(BaseModel):
    app_name: str = Field(default="QueueStorm Investigator API")
    api_v1_prefix: str = Field(default="")


settings = Settings()
