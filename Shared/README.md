# Contrato entre o Connectivity e a kext

O app inclui os cabeçalhos do protocolo em seu próprio projeto Xcode. As cópias presentes nos dois projetos devem ter o mesmo conteúdo.

| Cabeçalho | Uso na versão 0.1.30 |
| --- | --- |
| `Ath9kControlABI.h` | Controle da interface e consulta de redes. A ABI 1 usa pedido de 136 bytes e resposta de 2552 bytes, com até 32 BSS por página e até quatro páginas por consulta do app. O seletor 9 consulta a política das duas bandas com máscaras de 64 bits, sem alterar as estruturas da ABI 1. |
| `Ath9kAdvancedABI.h` | O autenticador conversa com a kext pelo seletor 7. A ABI 4 usa pedido de 2424 bytes e resposta de 2440 bytes. O pedido pode identificar a transação, indicar os canais de busca para 2,4 e 5 GHz e transportar o teto de potência em meios dB. A desconexão pode enviar BSSID e código de motivo. O evento de troca de canal informa canal, link e modo HT. |
| `Ath9kChannels.h` | Mapeia centros de canal, frequências e pares HT40 usados nos dois projetos. |
| `Ath9kHTCapabilities.h` | Gera os elementos HT com fluxos por direção, intervalos de guarda por largura e limite de agregação RX. |
| `Ath9kSupplicantPolicy.h` | Seleciona o caminho da rede mista e define as opções RSN usadas pelo app e pelo teste com o parser real do wpa_supplicant. |

Os cabeçalhos fixam os tamanhos das estruturas em tempo de compilação. A senha e a PMK ficam fora das respostas de consulta.
