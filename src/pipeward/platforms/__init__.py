"""Platform parsers: each normalizes one CI system into the shared Pipeline model."""

from pipeward.platforms.azure_pipelines import AzurePipelinesPlatform
from pipeward.platforms.base import Platform
from pipeward.platforms.github_actions import (
    ForgejoActionsPlatform,
    GiteaActionsPlatform,
    GitHubActionsPlatform,
)
from pipeward.platforms.gitlab_ci import GitLabCIPlatform
from pipeward.platforms.jenkins import JenkinsPlatform

ALL_PLATFORMS: dict[str, Platform] = {
    "github": GitHubActionsPlatform(),
    "gitlab": GitLabCIPlatform(),
    "jenkins": JenkinsPlatform(),
    "azure": AzurePipelinesPlatform(),
    "forgejo": ForgejoActionsPlatform(),
    "gitea": GiteaActionsPlatform(),
}

__all__ = ["ALL_PLATFORMS", "Platform"]
