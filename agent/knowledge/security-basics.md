# Fundamentos de Segurança da Informação (Security Basics)

Este documento reúne a base conceitual utilizada pelo agente em análises de AppSec, triagem de vulnerabilidades e recomendações defensivas.

## 1. Vulnerabilidade, Ameaça e Risco

| Conceito | Definição | Exemplo Prático |
| :--- | :--- | :--- |
| **Vulnerabilidade** | Fraqueza ou falha em um código, configuração, arquitetura ou processo que pode ser explorada. | Query SQL montada por concatenação de strings com entrada do usuário (`"SELECT ... '" + user + "'"`). |
| **Ameaça** | Qualquer agente, evento ou circunstância capaz de explorar uma vulnerabilidade e causar dano a um ativo. | Atacante automatizado realizando varredura em formulários de login expostos na web. |
| **Risco** | Probabilidade de uma ameaça explorar uma vulnerabilidade multiplicada pelo impacto ao negócio ou ao ativo. | Alto risco de acesso não autorizado ou vazamento da base de usuários se a rota de login estiver pública e sem validação. |

> **Relação prática:** uma *ameaça* explora uma *vulnerabilidade* para comprometer um ativo, gerando *risco*. Sem vulnerabilidade ou sem exposição/ameaça aplicável, o risco é reduzido.

## 2. A Tríade CID (Confidencialidade, Integridade e Disponibilidade)

Toda análise de impacto deve avaliar quais pilares da tríade CID (em inglês, *CIA Triad*) são afetados:

- **Confidencialidade (*Confidentiality*)**: garantir que informações sejam acessadas apenas por pessoas ou sistemas autorizados.
  - *Exemplo de violação*: extração de registros de clientes ou hashes de senha via SQL Injection.
- **Integridade (*Integrity*)**: assegurar que dados, códigos e configurações não sejam alterados ou corrompidos de forma indevida.
  - *Exemplo de violação*: alteração de saldo, criação de usuário administrador ou adulteração de registros no banco.
- **Disponibilidade (*Availability*)**: manter sistemas, serviços e dados acessíveis e operacionais quando necessários para usuários legítimos.
  - *Exemplo de violação*: remoção de tabelas, travamento da aplicação ou negação de serviço (DoS).

## 3. Boas Práticas Fundamentais de Segurança

1. **Consultas Parametrizadas (*Prepared Statements*)**: nunca concatenar ou interpolar entrada externa em comandos SQL, shell ou expressões dinâmicas. Separe sempre a estrutura da consulta dos dados fornecidos pelo usuário.
2. **Validação de Entrada e Codificação de Saída**: trate toda entrada externa como não confiável; valide tipo, formato e limites no servidor.
3. **Princípio do Menor Privilégio (*Least Privilege*)**: conceda a usuários, processos e contas de banco apenas as permissões estritamente necessárias para sua função.
4. **Defesa em Profundidade (*Defense in Depth*)**: combine múltiplas camadas de controle (código seguro, autenticação forte/hash de senhas com salt, firewall, segmentação, logs e monitoramento) para que a falha em uma camada não comprometa todo o sistema.
5. **Proteção de Credenciais e Segredos**: armazene senhas apenas com algoritmos adaptados (ex.: Argon2id, bcrypt, `scrypt` ou `PBKDF2`) e nunca deixe segredos hardcoded no código-fonte.
6. **Hardening e Gestão de Superfície de Ataque**: reduza portas e serviços expostos ao mínimo necessário, mantenha pacotes atualizados e avalie o contexto operacional antes de aplicar mudanças.
7. **Contexto Antes da Ação**: controles eficazes dependem do ambiente (laboratório isolado vs. produção, dados sensíveis vs. fictícios, provedor de nuvem, topologia de rede).

## 4. Referências de Mapeamento Defensivo

- **CWE / OWASP Top 10**: classifica fraquezas no código (ex.: `CWE-89` — *SQL Injection*, ligada a `A03:2021 - Injection`).
- **MITRE ATT&CK**: descreve táticas e técnicas observadas em incidentes para orientar detecção e defesa (ex.: `T1190 - Exploit Public-Facing Application` na tática *Initial Access*).
