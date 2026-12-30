# Validação 0.1.3

Transporte C aprovado: ABI inband, respostas inválidas zeradas, NotAttached/NoDevice terminais fechando sessão uma vez e NotReady transitório preservado, BSSID, PBKDF2 e PSK. Projeto/scheme/IDs/configurações e includes locais conferidos; ABI 1 idêntico à kext 0.0.68. Quatro fontes Swift e três fontes C/Objective-C no target; CLI separado.

Revisão dos caminhos de status indisponível, descarte de credencial pendente e perfil PS opcional. Perfis sem o campo PS continuam decodificáveis pelo Optional Codable. Opção padrão desligada e capacidade consultada antes do connect com PS.

Ambiente Linux: SwiftUI/AppKit/Keychain, compilação/link Xcode, recarga do provider e comportamento visual NÃO foram executados. Não há app pré-compilado no ZIP.
