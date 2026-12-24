"""
Model provider API schemas (`docs/agents/model-providers.md`).

A credential is accepted by `SecretSet` only and never returned: reads
carry `has_secret` and its last four characters.
"""

from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, SecretStr

from app.schemas.connections import Grants, Instant


ProviderKind = Literal['openai', 'anthropic', 'deepseek', 'gemini', 'openai_compatible', 'ollama', 'lmstudio']

ProviderMode = Literal['remote', 'local']

MODEL_PATTERN = r'^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$'


class ProviderBody(BaseModel):
    """
    Base of request bodies: unknown fields are refused.
    """

    model_config = ConfigDict(extra='forbid')


class ProviderFields(ProviderBody):
    """
    Settings shared by create and update.
    """

    display_name:               Optional[str] = Field(default=None, min_length=1, max_length=120)
    base_url:                   Optional[str] = Field(default=None, min_length=8, max_length=500)
    mode:                       Optional[ProviderMode] = None
    local_confirmed:            bool = False
    model:                      Optional[str] = Field(default=None, pattern=MODEL_PATTERN)
    context_limit:              Optional[int] = Field(default=None, ge=1024, le=10_000_000)
    max_output_tokens:          Optional[int] = Field(default=None, ge=16, le=200_000)
    timeout_seconds:            Optional[int] = Field(default=None, ge=5, le=600)
    price_input_per_mtok:       Optional[float] = Field(default=None, ge=0, le=10_000)
    price_output_per_mtok:      Optional[float] = Field(default=None, ge=0, le=10_000)
    budget_conversation_tokens: Optional[int] = Field(default=None, ge=1000, le=100_000_000)
    budget_daily_tokens:        Optional[int] = Field(default=None, ge=1000, le=1_000_000_000)
    enabled:                    Optional[bool] = None


class ProviderCreate(ProviderFields):
    """
    A new provider; `local_confirmed` must be true for a local one (the
    user confirmed the exact host and port).
    """

    kind:         ProviderKind
    display_name: str = Field(min_length=1, max_length=120)
    base_url:     str = Field(min_length=8, max_length=500)
    secret:       Optional[SecretStr] = Field(default=None, max_length=4096)


class ProviderUpdate(ProviderFields):
    """
    Changes; omitted fields keep their value, explicit nulls clear
    optional limits, prices and budgets.
    """


class DraftDiscover(ProviderBody):
    """
    Models of a provider being added or edited, before it is saved: the
    endpoint as typed and the credential typed now. With `provider_id`
    and no new credential, the stored credential is used only while the
    base URL is the stored one.
    """

    kind:            ProviderKind
    base_url:        str = Field(min_length=8, max_length=500)
    mode:            Optional[ProviderMode] = None
    local_confirmed: bool = False
    secret:          Optional[SecretStr] = Field(default=None, max_length=4096)
    provider_id:     Optional[int] = Field(default=None, ge=1)


class SecretSet(ProviderBody):
    """
    Set or replace a provider's credential.
    """

    value: SecretStr = Field(min_length=1, max_length=4096)


class ProviderGrantsUpdate(ProviderBody):
    """
    The provider agent's grants (a preset or an explicit set) and the
    grants it may use without asking (`resource.action`, never `read`).
    """

    preset:       Optional[str] = Field(default=None, max_length=40)
    grants:       Optional[Grants] = None
    auto_approve: Optional[List[str]] = Field(default=None, max_length=100)


class LastTest(BaseModel):
    """
    The result of the last connection test.
    """

    at:      Instant
    ok:      Optional[bool]
    code:    Optional[str]
    message: Optional[str]


class ProviderRead(BaseModel):
    """
    A provider, never its credential.
    """

    id:                         int
    agent_id:                   Optional[str]
    kind:                       str
    display_name:               str
    base_url:                   str
    mode:                       str
    local_host:                 Optional[str]
    local_port:                 Optional[int]
    model:                      Optional[str]
    context_limit:              Optional[int]
    max_output_tokens:          int
    timeout_seconds:            int
    price_input_per_mtok:       Optional[float]
    price_output_per_mtok:      Optional[float]
    budget_conversation_tokens: Optional[int]
    budget_daily_tokens:        Optional[int]
    enabled:                    bool
    has_secret:                 bool
    secret_last4:               Optional[str]
    capabilities:               Dict[str, bool]
    grants:                     Grants
    preset:                     Optional[str]
    auto_approve:               List[str]
    last_test:                  LastTest
    created_at:                 Instant
    updated_at:                 Instant


class ModelRead(BaseModel):
    """
    One model a provider offers.
    """

    id:            str
    label:         str
    context_limit: Optional[int] = None


class TestResult(BaseModel):
    """
    A connection test: reachable, credential accepted, models listed.
    """

    ok:          bool
    code:        Optional[str] = None
    message:     Optional[str] = None
    model_count: int = 0
    latency_ms:  int = 0
    models:      List[ModelRead] = Field(default_factory=list)


class UsageTotals(BaseModel):
    """
    Totals: tokens as reported (actual) and the estimated cost, apart.
    """

    calls:          int = 0
    input_tokens:   int = 0
    output_tokens:  int = 0
    estimated_cost: Optional[float] = None
    unpriced_calls: int = 0


class UsageRow(UsageTotals):
    """
    Totals of one provider, day or conversation.
    """

    key:   str
    label: str


class UsageSummary(BaseModel):
    """
    Usage over a period.
    """

    days:            int
    totals:          UsageTotals
    by_provider:     List[UsageRow]
    by_day:          List[UsageRow]
    by_conversation: List[UsageRow]


class PresetCatalog(BaseModel):
    """
    The provider presets and the grants that can be allowed without asking.
    """

    presets:       List[Dict[str, object]]
    grant_presets: List[Dict[str, object]]


class PreviewRequest(ProviderBody):
    """
    What would be shared by a message: its workspace and conversation (none
    for a new one), its references and whether context is shared.
    """
    conversation_id: Optional[int] = Field(default=None, ge=1)
    refs:            List[Dict[str, object]] = Field(default_factory=list, max_length=50)
    share_context:   bool = True


class PreviewRef(BaseModel):
    """
    One attached reference and how it is shared.
    """

    kind:      str
    id:        str
    sensitive: bool
    visible:   bool


class SharingPreview(BaseModel):
    """
    What a provider would receive: where it goes, the redacted context
    view, references (ids only; sensitive ones need approval) and how
    many functions are offered and how many of them ask first.
    """

    provider_id:    int
    display_name:   str
    destination:    str
    mode:           str
    model:          Optional[str]
    context:        Optional[Dict[str, object]]
    context_shared: bool
    redacted:       bool
    refs:           List[PreviewRef]
    sensitive:      int
    tools_offered:  int
    tools_ask:      int
    notice:         str
