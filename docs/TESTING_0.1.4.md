# Connectivity 0.1.4 — testes

1. Compile `sh scripts/build-app.sh` e `sh scripts/build-cli.sh` no macOS. A kext e o app ficam em projetos diferentes; nenhum build depende da pasta do outro.
2. Com kext .69, busque/conecte/cancele/desconecte. Senha só deve ser salva no Keychain após link protegido. Perfis antigos abrem com A-MSDU desligado.
3. Teste a opção experimental Agregar quadros pequenos apenas depois do ciclo básico; desligue/reconecte para comparar.
4. Com kext anterior, scan volta ao passivo; a opção nova exige capacidade e fica indisponível. Não deve haver erro de tamanho/versão ABI.
5. Recarga da kext com app aberto deve invalidar link/IP antigos e reabrir transporte em consulta posterior. Forget deve apagar perfil e senha; falha de transporte não deve manter estado antigo.

Xcode/SwiftUI/Keychain não foram executados no ambiente Linux. Os testes C verificam apenas transporte/limites. O roteiro detalhado de rádio está no pacote da kext em docs/TESTING_0.0.69.md.
