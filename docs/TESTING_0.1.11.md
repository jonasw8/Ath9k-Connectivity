# Testar Ath9k Connectivity 0.1.11

Carregue **Ath9kMac 0.0.75**. Na pasta que contém o projeto Xcode do app:

```sh
sh scripts/build-app.sh Release
open "build/Release/Ath9k Connectivity.app"
```

1. Conecte a um AP WPA2/CCMP com a opção **Usar autenticador externo e roaming automático**. Confirme o IPv4 na interface da Ath9k.
2. Clique em **Desconectar**. Confirme a saída, a kext ainda carregada e a possibilidade de reconectar sem reinstalar.
3. Clique em **Esquecer rede** e confira a remoção do perfil salvo. Digite a senha e reconecte.
4. Com AP de teste que envie CSA, troque o canal com a estação conectada. A troca de canal deve aparecer no app com o mesmo BSSID. O log `Ath9kChannelSwitchStatus` da kext informa o resultado do retune.
5. Para repetir com o backend WPA2 nativo, desative a opção do autenticador externo. O roteiro de F9 e a coleta de desconexão ficam em `docs/TESTING_0.0.75.md` do projeto da kext.

```sh
sh scripts/collect-auth-diagnostics.sh > "$HOME/Desktop/ath9k-0111-auth.txt"
```

Esse roteiro começa por WPA2. O caso WPA3 SAE exclusivo no ZTE fica para a revisão de interoperabilidade.
