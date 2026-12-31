# Desafio de Cibersegurança — Triagem de Alerta Amazon GuardDuty

**Cenário:** `UnauthorizedAccess:EC2/SSHBruteForce` (instância EC2 de homologação em sub-rede pública)
**Público da análise:** pessoa de plantão da equipe de infraestrutura (experiente em Linux, iniciante em segurança na AWS)
**Decisão buscada:** definir se o acesso à instância deve ser derrubado imediatamente ou se a investigação continua antes de agir

> **Nota de rigor metodológico:** esta entrega utiliza exclusivamente os dados informados no caso. Não foram inventados ID de instância, ID de security group, endereço IP de origem, número de conta, região AWS, data exata ou regras adicionais de rede.

---

## Parte A — Prompt estruturado e preenchido

```text
Atue como analista de segurança em nuvem e me apoie na triagem de um alerta do Amazon GuardDuty.

Dados do achado:
- Tipo: UnauthorizedAccess:EC2/SSHBruteForce
- Recurso afetado: instância EC2 em sub-rede pública que hospeda a API de homologação de um e-commerce
- Severidade: 8.0 (alta)
- Janela: terça-feira, das 02h10 às 03h40 (horário de Brasília)
- Resumo do alerta: tentativas repetidas de autenticação SSH na porta 22, vindas de um único IP externo, por aproximadamente 90 minutos

Público-alvo: analista de plantão de infraestrutura, com domínio de Linux e pouca experiência em segurança na AWS.
Objetivo final: decidir entre bloquear o acesso à instância imediatamente ou manter a investigação em curso antes de agir.

Contexto confirmado até agora:
- Função e impacto: hospeda a API de homologação; indisponibilidade paralisa o time de QA, sem impacto a clientes.
- Acesso legítimo esperado: apenas desenvolvedores, via SSH, saindo do escritório e da VPN corporativa.
- Controles conhecidos: security group herdado liberando TCP/22 para qualquer origem; CloudTrail habilitado na região; VPC Flow Logs ativos na VPC; acesso por par de chaves, sem login por senha.
- Pendências: não confirmei se algum login foi bem-sucedido nem se o IP de origem aparece em outros achados.

Formato esperado (nessa exata sequência):
1. Explicação simples do significado do alerta
2. Hipóteses em ordem de probabilidade
3. Evidências que confirmam e descartam cada hipótese, indicando onde consultá-las
4. Plano de contenção dividindo ações reversíveis e irreversíveis
5. Pendências para encerramento do caso

Restrições:
- Trabalhe exclusivamente com os dados enviados, sem inventar IDs de instância/security group, IP de origem, conta, datas ou regras extras.
- Sinalize como hipótese qualquer ponto não confirmado pelo enunciado.
- Não classifique como falso positivo sem explicitar a evidência exigida.
- Informe o impacto em uma linha antes de propor qualquer medida que interrompa acesso, exclua recurso ou invalide credenciais.
- Quando faltar informação, aponte objetivamente o que precisa ser informado.
- Antes de fechar a conclusão, faça perguntas se algum dado essencial estiver ausente.
```

---

## Parte B — Perguntas obrigatórias antes da conclusão definitiva

Aplicando a regra final do prompt, os itens abaixo ainda precisam ser respondidos para encerrar o caso com segurança (nenhum deles foi preenchido por suposição):

1. **Identificação e data:** qual é a data exata (dia/mês/ano) da terça-feira (para converter `02h10–03h40` BRT para UTC), o endereço IP externo de origem, o ID da instância EC2, o ID do security group e a região AWS?
2. **Resultado das tentativas e correlação:** houve algum login aceito nos logs do servidor SSH? O mesmo endereço IP de origem aparece em outros achados do GuardDuty?
3. **Rede e sistema:** quais são os IPs/blocos do escritório e da VPN da empresa, qual distribuição Linux roda na instância, existem outras portas além da `22` usadas pela API e há Network ACL customizada na sub-rede pública?
4. **Permissões e alcance:** a instância possui permissões IAM (role/credenciais) ou segredos que alcancem outros ambientes (especialmente produção)?
5. **Logs e autorização:** onde estão armazenados os VPC Flow Logs (e por quanto tempo ficam retidos) e o time de desenvolvimento/segurança confirma ou nega qualquer teste ou automação nessa janela?

---

## Parte C — Análise completa do achado (ordem obrigatória 1 a 5)

### 1. O que esse achado indica, em linguagem simples

O Amazon GuardDuty detectou tentativas repetidas de conexão SSH na porta `22` contra a instância EC2 de homologação (posicionada em sub-rede pública), originadas de um único endereço IP externo, durante cerca de noventa minutos — entre `02h10` e `03h40` de uma terça-feira, horário de Brasília — com severidade `8.0` (alta).

Em linguagem direta: **o alerta indica volume repetitivo de tentativas de login SSH, mas não confirma por si só que alguém conseguiu entrar.**

Fazendo a ponte com Linux:
- **Security group:** age como um firewall externo à VM (permitindo apenas regras de liberação). Como ele libera a porta `22` para qualquer origem, qualquer IP da internet consegue alcançar o serviço SSH.
- **Par de chaves sem autenticação por senha:** reduz bastante o sucesso de força bruta por senha, mas **só protege efetivamente se a configuração real do servidor SSH na máquina corresponder a essa informação e se nenhuma chave privada tiver vazado** — pontos ainda não verificados.
- **CloudTrail:** registra chamadas de API na conta AWS dentro da região.
- **VPC Flow Logs:** registram metadados de tráfego de rede (origem, destino, porta e decisão de aceitação/rejeição), sem conteúdo de pacotes.

**Orientação inicial para a decisão de plantão:** com as informações atuais, **não há confirmação de invasão**, mas há exposição real da porta `22` sob severidade alta. A medida proporcional é aplicar primeiro uma contenção **reversível** no acesso SSH externo e verificar imediatamente se houve login bem-sucedido, antes de pensar em isolar ou destruir a instância.

*(Falta informar: endereço IP externo de origem, data exata do evento, ID da instância, ID do security group e região AWS.)*

---

### 2. Hipóteses possíveis, da mais provável para a menos provável

*(Todas as opções abaixo são marcadas como **[Hipótese]**, pois ainda não há evidências suficientes para confirmar nenhuma delas.)*

1. **[Hipótese 1 — mais provável] Ataque automatizado ou tentativa externa de força bruta sem sucesso:** um agente externo encontrou a porta `22` exposta para qualquer origem e disparou tentativas repetidas durante a madrugada. Como a instância informa usar par de chaves sem autenticação por senha, as tentativas tenderiam a ser rejeitadas.
2. **[Hipótese 2] Atividade legítima fora do padrão (erro operacional, automação ou teste autorizado):** um membro do time de desenvolvimento, um script não documentado ou um teste de segurança autorizado gerou múltiplas tentativas a partir de um único IP externo. *(Não é possível concluir falso positivo sem evidência de que o IP é legítimo e de que a atividade estava prevista.)*
3. **[Hipótese 3] Login bem-sucedido (comprometimento da instância):** alguma tentativa passou — por divergência na configuração real do SSH (por exemplo, senha habilitada sem conhecimento do time), chave privada vazada/reutilizada ou outra falha não informada.
4. **[Hipótese 4 — menos provável com os dados atuais] Pós-exploração ou movimento para outros recursos:** após eventual acesso (Hipótese 3), o atacante usou a instância para interagir com serviços da AWS ou tentar alcançar outros alvos.

---

### 3. Evidências que confirmam ou descartam cada hipótese (e onde encontrar)

*(Os serviços de log da AWS usam UTC; falta a **data exata** da terça-feira para converter `02h10–03h40` BRT. No Linux, o caminho exato dos logs SSH depende da **distribuição Linux**, não informada.)*

| Hipótese | Evidência que confirma (onde encontrar) | Evidência que descarta (onde encontrar) |
|---|---|---|
| **Hipótese 1** — Tentativa externa sem sucesso | Apenas falhas de autenticação vindas do IP externo, sem login aceito nem sessões/alterações anômalas (**logs do servidor SSH no Linux / `journalctl`, `last`, `who`**). | Qualquer login aceito vindo do IP externo (**logs SSH no Linux**), ou comprovação de que o IP pertence ao escritório/VPN/teste autorizado (**inventário de rede e confirmação com o time**). |
| **Hipótese 2** — Atividade legítima / possível falso positivo | **Critério obrigatório para falso positivo:** comprovação de que o IP pertence ao escritório, VPN, desenvolvedor ou teste autorizado **+** confirmação de atividade esperada nessa janela **+** ausência de alterações não autorizadas (**inventário de IPs/VPN, histórico de mudanças, confirmação do time e logs SSH no Linux**). | IP não reconhecido por nenhum time/fornecedor autorizado (**inventário e confirmação interna**) ou presença do mesmo IP em outros achados suspeitos (**Amazon GuardDuty**). |
| **Hipótese 3** — Comprometimento (login bem-sucedido) | Qualquer login aceito vindo do IP de origem na janela ou logo após, ou sinais de alteração como novas chaves autorizadas, usuários, tarefas agendadas ou processos desconhecidos (**logs SSH, `authorized_keys`, `/etc/passwd`, `cron`, processos/conexões no Linux**); sessões mais longas ou maior volume de bytes na porta `22` (**VPC Flow Logs**). | Zero logins aceitos, configuração real do SSH confirmando autenticação por senha desativada e ausência de mudanças no sistema, com logs íntegros (**logs locais e `sshd_config`**, cruzados com **VPC Flow Logs** caso haja suspeita de adulteração local). |
| **Hipótese 4** — Pós-exploração / movimento lateral | Chamadas de API anômalas na AWS após as `02h10` BRT (**AWS CloudTrail na região**), conexões de saída inesperadas (**VPC Flow Logs**) ou o mesmo IP em outros achados (**Amazon GuardDuty**). | Ausência de eventos anômalos no **CloudTrail**, de tráfego suspeito nos **VPC Flow Logs** e de outros achados no **GuardDuty**, somada ao descarte da Hipótese 3. |

*(Falta informar: onde os VPC Flow Logs são armazenados, retenção disponível e se a instância possui permissões IAM/credenciais anexadas para direcionar a busca no CloudTrail.)*

---

### 4. Contenção sugerida (reversível vs. irreversível)

**Decisão recomendada agora:** **não desligue nem apague a instância neste momento.** Execute a contenção reversível da porta `22` e valide imediatamente os logs para confirmar ou descartar a Hipótese 3.

#### Ações reversíveis

1. **Restringir a porta `22` no security group** (remover a liberação para qualquer origem e permitir apenas as faixas oficiais do escritório e da VPN corporativa).
   - **Impacto:** derruba conexões SSH vindas de fora do escritório/VPN, mantendo o acesso esperado do time de desenvolvimento e preservando a API de homologação se ela não depender da porta `22` (*falta confirmar IPs do escritório/VPN e portas usadas pela API*).
   - *Detalhe AWS:* security groups aceitam apenas regras de permissão (`ALLOW`). Caso os IPs do escritório/VPN ainda não estejam confirmados, pode-se avaliar um bloqueio (`DENY`) específico do IP de origem na Network ACL da sub-rede pública (*falta informar o IP de origem e qual Network ACL está associada*).

2. **Isolar completamente a instância em um security group sem entrada e sem saída** *(aplicar apenas se houver evidência das Hipóteses 3 ou 4, ou impossibilidade de validar logs em tempo hábil)*.
   - **Impacto:** derruba imediatamente todo acesso SSH e da API de homologação, paralisando o time de QA (sem afetar clientes), mas mantém a instância ligada para preservar evidências em memória e disco.

3. **Criar snapshot do volume de disco da instância antes de intervenções destrutivas** *(caso haja indício de comprometimento)*.
   - *(Não derruba acesso, não apaga recurso e não revoga credencial; apenas gera uma cópia de disco para perícia e consome armazenamento.)*

#### Ações irreversíveis (ou de difícil reversão)

*(Executar somente se houver confirmação de comprometimento nas Hipóteses 3 ou 4.)*

1. **Revogar ou rotacionar o par de chaves SSH e quaisquer credenciais/segredos armazenados na instância.**
   - **Impacto:** derruba o acesso SSH atual do time de desenvolvimento até a distribuição da nova chave e pode interromper integrações da API de homologação que dependam dessas credenciais (parando o QA, sem afetar clientes).

2. **Encerrar (`terminate`) a instância e reconstruí-la a partir de uma imagem limpa.**
   - **Impacto:** apaga a instância e dados locais não persistidos externamente, interrompendo a API de homologação e paralisando o QA (sem afetar clientes) até a recriação.

*(Falta informar se alguma credencial ou conexão de homologação é compartilhada com produção — caso seja, a rotação se torna prioritária diante de qualquer sinal da Hipótese 3.)*

---

### 5. O que ainda falta para fechar o caso

**Dados ausentes que precisam ser coletados:**
- Data exata da terça-feira (conversão de `02h10–03h40` BRT para UTC).
- Endereço IP externo de origem.
- ID da instância EC2, ID do security group e região AWS.
- Faixas/IPs oficiais do escritório e da VPN corporativa.
- Network ACL associada à sub-rede pública e portas da API além da `22`.
- Distribuição Linux da instância.
- Permissões IAM/credenciais anexadas à instância e eventual compartilhamento de segredos ou rede com outros ambientes (como produção).
- Local de armazenamento e retenção dos VPC Flow Logs.

**Verificações técnicas pendentes:**
- Conferir nos logs SSH se houve qualquer login aceito na janela ou logo após.
- Verificar a configuração efetiva do servidor SSH (`sshd_config`), usuários, chaves autorizadas, agendamentos e processos ativos.
- Buscar no GuardDuty outros achados associados ao mesmo IP de origem.
- Analisar VPC Flow Logs e CloudTrail na janela convertida para UTC para descartar ou confirmar pós-exploração.
- Confirmar com o time de desenvolvimento/segurança se havia algum acesso legítimo, automação ou teste previsto nesse período.

---

## Resumo executivo para registro do ticket

> Alerta `UnauthorizedAccess:EC2/SSHBruteForce` (severidade `8.0`, alta) contra a instância EC2 da API de homologação entre `02h10` e `03h40` de terça-feira (horário de Brasília), originado de um único IP externo na porta `22`. Recomendação imediata: **restringir de forma reversível a porta `22` no security group** sem derrubar a instância, e condicionar qualquer isolamento total, rotação de credenciais ou destruição à verificação de logins aceitos no Linux, correlação no GuardDuty e auditoria no CloudTrail/VPC Flow Logs.
