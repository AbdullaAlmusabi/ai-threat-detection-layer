# Scaling ideas: connecting ShieldGuard to a real enterprise

ShieldGuard is a prototype that runs on one PC. This document collects ideas for using it
in a company. Only items marked **Built** exist today; the rest are design ideas.

## The main idea

ShieldGuard is a gateway, so an application connects by changing one thing: the address it
sends its AI requests to. The application and the model stay the same.

```
Employee chat page ──┐
Customer chatbot   ──┼──► ShieldGuard gateway ──► company's AI model
Internal AI tools  ──┘            │
                                  ▼
                        SOC dashboard / company SIEM
```

This works today for applications that use Ollama's `/api/chat` or `/api/generate`.

## Ways to connect

| Scenario | How it connects | Status |
|---|---|---|
| Ollama Desktop or CLI on one PC | Gateway takes over Ollama's usual address | **Built** |
| Company app or chatbot | App sends requests to the gateway, with an `X-End-User-ID` header per user | **Built** for Ollama-format apps on the same PC; other machines need the network work below |
| Online store assistant | Store backend passes its anonymous visitor ID | Designed: [integration-ecommerce.md](integration-ecommerce.md) |
| People on other laptops | Open WebUI in front of the gateway (below) | Idea |
| Apps using the OpenAI format | Inspect `/v1/chat/completions` (refused today, so it cannot be used as a bypass) | Idea; opens up the most existing apps |
| Cloud-hosted models | Forward to other model providers as well as Ollama | Idea |

### Remote users through a web page

```
Laptop browser ──► Open WebUI (login) ──► ShieldGuard gateway ──► Ollama
```

Open WebUI is an existing chat interface for Ollama, so users need only a browser.

- Expose only Open WebUI, over HTTPS. Keep the gateway, model server and SOC private.
- Create accounts for users and turn off public sign-up.
- Add Open WebUI's route to the gateway (for example `host.docker.internal`) to
  `SHIELDGUARD_ALLOWED_HOSTS`.
- Map Open WebUI's forwarded user ID to ShieldGuard's client ID. Otherwise all users appear as
  one client, and blocking one person blocks everyone.

## What an enterprise deployment needs

| Need | Today | Idea |
|---|---|---|
| Admin login | **Built:** company single sign-on (OIDC) with an admin role; off by default, tested only with a simulated provider | Test with a real provider such as Entra ID |
| Application login | None on the Ollama endpoints; `X-End-User-ID` is trusted as sent | An API key per application; accept user IDs only from authenticated apps |
| Network security | Local PC only | HTTPS, and a firewall so the model is reachable only through the gateway |
| Security team alerts | SOC dashboard, CSV/JSON export | Send events to a SIEM (Splunk, Microsoft Sentinel); email or Teams alerts |
| Storage | SQLite file | Shared database such as PostgreSQL, with retention rules |
| Many users | One gateway, one GPU | Several gateways behind a load balancer; Llama Guard on its own GPU |
| Different departments | One policy for everyone | Policy, allowed tools and data rules per department or application |
| Abuse control | **Built:** block a conversation or client | Rate limits and temporary blocks |
| Deployment | `Start.bat`; the Docker setup is frozen and out of date | Maintained containers |

## Suggested order

1. Close the detection gaps, especially requests that can skip inspection.
2. Add application API keys and HTTPS.
3. Support the OpenAI format.
4. Connect a SIEM.
5. Move to a shared database and several gateways.
