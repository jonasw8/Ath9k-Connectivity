# Testar o painel 9K no macOS

Compile o app dentro da pasta que contém `Ath9k Connectivity.xcodeproj`.

```sh
sh scripts/build-app.sh Release
open "build/Release/Ath9k Connectivity.app"
```

Encerre a versão anterior pelo ícone na barra de menus antes de abrir o build novo. Procure **9K** junto ao símbolo de Wi‑Fi. O ícone colorido aparece no Finder no arquivo do app.

| Ensaio | Resultado esperado |
| --- | --- |
| Alterne entre modo claro e escuro e abra o painel | Ícone **9K** e linhas de rede legíveis. O painel fecha ao clicar fora. |
| Clique em **Buscar redes** | A busca mostra o botão de cancelar. No resultado aparecem SSID, canal, sinal e segurança. |
| Selecione a rede WPA2 | A senha é pedida no painel. Após associar, confira o check no BSSID, o `enX` e o IPv4. |
| Desconecte e clique em **Reconectar** | O formulário usa o último perfil. Deixe a senha em branco para usar a credencial salva. |
| Clique em **Outra rede…** | O formulário permite escolher SSID, BSSID, canal e segurança do AP. |
| Abra **Opções → Ajustes da Ath9k…** | As três abas abrem numa janela. Os controles avançados dependem das capacidades da placa. |

Para comparar com a 0.1.12, carregue a mesma kext Ath9kMac 0.0.76 e use o mesmo ponto de acesso. Nas famílias novas, comece com rede de 2,4 GHz, canal 1, modo b/g/n misto e WPA2-Personal AES.
