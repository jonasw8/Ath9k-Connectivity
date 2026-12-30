# Fontes e build

wpa_supplicant 2.12: https://w1.fi/releases/wpa_supplicant-2.12.tar.gz
SHA256: 08e23937e16d0155e55cab2b51f51fbe10d80a1aa91c4e15442645059b737ef6
A árvore em Vendor/wpa_supplicant é uma cópia preservada do arquivo oficial; licença BSD conforme README/COPYING upstream.

OpenSSL 3.5.9: https://www.openssl.org/source/openssl-3.5.9.tar.gz
SHA256: 603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a
O tar oficial está em Vendor; inclui LICENSE.txt (Apache-2.0). O build verifica seu checksum e usa no-shared/no-module para incorporar providers, incluindo o legacy necessário a MSCHAPv2, sem dylib Homebrew.

prepare.py cria uma cópia de build e registra o backend Ath9k; não modifica os fontes vendorizados. O backend e o transporte customizados usam BSD-3-Clause. CONFIG_TESTING_OPTIONS e driver none são ativados somente no build de testes de host, nunca no app.

O backend anuncia FT e usa o SME do wpa_supplicant. FT via sistema de distribuição depende da capacidade da kext e do domínio de mobilidade do AP. O backend não permite transmissão arbitrária fora do canal e não oferece GCMP ou Suite-B-192. O SME negocia PMF. A kext verifica a proteção e a repetição de quadros de gerenciamento. A interface Enterprise do app exige CA e domain_match.

A cópia de build de sme.c inclui a extensão local ath9kmac_sme.inc. No backend Ath9kMac, o prazo de preparação depende de ATH9K_ADV_AUTH_PREPARATION_SECONDS (105 s na 0.1.15). O evento Ready abre o prazo para resposta do ponto de acesso (7 s para SAE). O gerador valida os pontos de inserção e falha se o upstream não for reconhecido.

Na 0.1.8, CONFIG_L2_PACKET=ath9kmac seleciona o módulo local de identidade, pois l2_packet_none.c é um exemplo que não conserva o MAC informado pelo driver. EAPOL permanece exclusivamente no control port IOKit. SHA-384/SHA-512 são habilitados para os grupos H2E 20/21. Vendor não é modificado.
