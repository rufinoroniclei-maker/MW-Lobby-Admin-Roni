use chrono::Local;
use cursive::{
    traits::*,
    views::{Button, Dialog, LinearLayout, ListView, Panel, ScrollView, TextView},
    Cursive, CursiveExt,
};
use pcap::{Capture, Device};
use regex::Regex;
use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

#[derive(Clone, Debug)]
struct Jogador {
    ip: String,
    nick: String,
    jogo: String,
    status: String,
}

type EstadoJogadores = Arc<Mutex<HashMap<String, Jogador>>>;
type RegrasFirewall = Arc<Mutex<HashSet<String>>>;
type IpSelecionado = Arc<Mutex<Option<String>>>;

fn main() {
    let jogadores: EstadoJogadores = Arc::new(Mutex::new(HashMap::new()));
    let regras_firewall: RegrasFirewall = Arc::new(Mutex::new(HashSet::new()));
    let selecionado: IpSelecionado = Arc::new(Mutex::new(None));

    if let Err(e) = capture_packets(Arc::clone(&jogadores)) {
        eprintln!("Erro ao inicializar captura: {}", e);
    }

    run_gui(jogadores, regras_firewall, selecionado);
}

fn capture_packets(jogadores: EstadoJogadores) -> Result<(), Box<dyn std::error::Error>> {
    let device = Device::lookup()?
        .ok_or("Nenhuma interface de rede encontrada")?;

    let mut cap = Capture::from_device(device)?
        .promisc(false)
        .snaplen(2048)
        .timeout(10)
        .open()?;

    let filtro = "udp and (port 28960 or (port >= 27014 and port <= 27016))";
    cap.filter(filtro, true)?;

    thread::spawn(move || loop {
        match cap.next_packet() {
            Ok(packet) => {
                process_udp_pkt(packet.data, &jogadores);
            }
            Err(pcap::Error::TimeoutExpired) => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                eprintln!("Erro na captura de pacote: {}", e);
                break;
            }
        }
    });

    Ok(())
}

fn is_public_ip(ip: Ipv4Addr) -> bool {
    !ip.is_private() && !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast()
}

fn is_mw_port(port: u16) -> bool {
    port == 28960 || (27014..=27016).contains(&port)
}

fn extract_nick(payload: &[u8]) -> String {
    let texto = String::from_utf8_lossy(payload);
    let regex = Regex::new(r"[a-zA-Z0-9_\-\.\[\]\(\)\s]{3,25}").unwrap();

    for cap in regex.find_iter(&texto) {
        let candidate = cap.as_str().trim();
        if candidate.len() >= 3
            && !candidate.contains("connect")
            && !candidate.contains("getinfo")
            && !candidate.contains("ping")
        {
            return candidate.to_string();
        }
    }

    "Desconhecido".to_string()
}

fn process_udp_pkt(pkt_data: &[u8], jogadores: &EstadoJogadores) {
    const ETH_LEN: usize = 14;
    if pkt_data.len() < ETH_LEN + 28 {
        return;
    }

    let ethertype = u16::from_be_bytes([pkt_data[12], pkt_data[13]]);
    if ethertype != 0x0800 {
        return;
    }

    let ip_hdr = &pkt_data[ETH_LEN..];
    let version = ip_hdr[0] >> 4;
    let ihl = (ip_hdr[0] & 0x0f) as usize * 4;
    if version != 4 || ihl < 20 || pkt_data.len() < ETH_LEN + ihl + 8 {
        return;
    }

    let proto = ip_hdr[9];
    if proto != 17 {
        return;
    }

    let src_ip = Ipv4Addr::new(ip_hdr[12], ip_hdr[13], ip_hdr[14], ip_hdr[15]);
    let dst_ip = Ipv4Addr::new(ip_hdr[16], ip_hdr[17], ip_hdr[18], ip_hdr[19]);

    if !is_public_ip(src_ip) && !is_public_ip(dst_ip) {
        return;
    }

    let udp_hdr = &ip_hdr[ihl..];
    let src_port = u16::from_be_bytes([udp_hdr[0], udp_hdr[1]]);
    let dst_port = u16::from_be_bytes([udp_hdr[2], udp_hdr[3]]);

    if !is_mw_port(dst_port) && !is_mw_port(src_port) {
        return;
    }

    let payload = &udp_hdr[8..];
    let nick = extract_nick(payload);
    let ip_str = src_ip.to_string();

    if let Ok(mut mapa) = jogadores.lock() {
        mapa.entry(ip_str.clone()).or_insert_with(|| Jogador {
            ip: ip_str,
            nick,
            jogo: "MW3".to_string(),
            status: "Liberado".to_string(),
        });
    }
}

fn adicionar_notificacao(siv: &mut Cursive, mensagem: &str) {
    let linha = format!("[{}] {}\n", Local::now().format("%H:%M"), mensagem);
    siv.call_on_name("notificacoes", |view: &mut TextView| {
        let atual = view.get_content().source().to_string();
        view.set_content(format!("{}{}", atual, linha));
    });
}

fn update_tabela(siv: &mut Cursive, jogadores: &EstadoJogadores, selecionado: &IpSelecionado) {
    let itens: Vec<(String, String)> = if let Ok(mapa) = jogadores.lock() {
        let mut lista: Vec<Jogador> = mapa.values().cloned().collect();
        lista.sort_by(|a, b| a.ip.cmp(&b.ip));
        lista
            .into_iter()
            .map(|j| {
                let label = format!("{} | {} | {} | {}", j.ip, j.nick, j.jogo, j.status);
                (label, j.ip)
            })
            .collect()
    } else {
        Vec::new()
    };

    let sel_ref = Arc::clone(selecionado);
    siv.call_on_name("jogadores", |view: &mut ListView| {
        view.clear();
        for (label, ip) in itens {
            let ip_clone = ip.clone();
            let sel = Arc::clone(&sel_ref);
            let btn = Button::new(label, move |s: &mut Cursive| {
                if let Ok(mut guard) = sel.lock() {
                    *guard = Some(ip_clone.clone());
                }
                adicionar_notificacao(s, &format!("Selecionado: {}", ip_clone));
            });
            view.add_child(&ip, btn);
        }
    });
}

fn alterar_status_ip(
    siv: &mut Cursive,
    jogadores: &EstadoJogadores,
    regras: &RegrasFirewall,
    selecionado: &IpSelecionado,
    bloquear: bool,
) {
    let ip_opt = selecionado.lock().ok().and_then(|g| g.clone());

    if let Some(ip) = ip_opt {
        if let Ok(mut mapa) = jogadores.lock() {
            if let Some(jogador) = mapa.get_mut(&ip) {
                jogador.status = if bloquear {
                    "Bloqueado".to_string()
                } else {
                    "Liberado".to_string()
                };
            }
        }

        if let Ok(mut set) = regras.lock() {
            if bloquear {
                set.insert(ip.clone());
            } else {
                set.remove(&ip);
            }
        }

        update_tabela(siv, jogadores, selecionado);
        let msg = if bloquear {
            format!("IP {} marcado como Bloqueado", ip)
        } else {
            format!("IP {} marcado como Liberado", ip)
        };
        adicionar_notificacao(siv, &msg);
    } else {
        adicionar_notificacao(siv, "Pressione Enter num jogador na lista para selecionar");
    }
}

fn bloquear_ip(
    siv: &mut Cursive,
    jogadores: &EstadoJogadores,
    regras: &RegrasFirewall,
    selecionado: &IpSelecionado,
) {
    alterar_status_ip(siv, jogadores, regras, selecionado, true);
}

fn desbloquear_ip(
    siv: &mut Cursive,
    jogadores: &EstadoJogadores,
    regras: &RegrasFirewall,
    selecionado: &IpSelecionado,
) {
    alterar_status_ip(siv, jogadores, regras, selecionado, false);
}

fn exportar_logs(siv: &mut Cursive, jogadores: &EstadoJogadores) {
    let mut content = String::new();
    if let Ok(mapa) = jogadores.lock() {
        for jogador in mapa.values() {
            content.push_str(&format!(
                "{},{},{},{}\n",
                jogador.ip, jogador.nick, jogador.jogo, jogador.status
            ));
        }
    }

    match std::fs::write("logs.csv", content) {
        Ok(_) => adicionar_notificacao(siv, "Logs salvos como logs.csv"),
        Err(e) => adicionar_notificacao(siv, &format!("Erro ao salvar logs: {}", e)),
    }
}

fn run_gui(jogadores: EstadoJogadores, regras: RegrasFirewall, selecionado: IpSelecionado) {
    let mut siv = Cursive::default();
    siv.set_fps(4);
    siv.add_global_callback('q', |s| s.quit());

    let layout = LinearLayout::vertical()
        .child(TextView::new(
            "[Enter] Selecionar | [b] Bloquear | [r] Liberar | [e] Exportar | [u] Atualizar | [q] Sair",
        ))
        .child(
            Panel::new(
                ScrollView::new(ListView::new().with_name("jogadores")).fixed_size((76, 12)),
            )
            .title("Jogadores Detetados"),
        )
        .child(
            Panel::new(
                ScrollView::new(TextView::new("Pronto.\n").with_name("notificacoes"))
                    .fixed_size((76, 6)),
            )
            .title("Notificações"),
        );

    siv.add_layer(Dialog::around(layout).title("Packet Monitor"));

    let jog_b = Arc::clone(&jogadores);
    let reg_b = Arc::clone(&regras);
    let sel_b = Arc::clone(&selecionado);
    siv.add_global_callback('b', move |s| bloquear_ip(s, &jog_b, &reg_b, &sel_b));

    let jog_r = Arc::clone(&jogadores);
    let reg_r = Arc::clone(&regras);
    let sel_r = Arc::clone(&selecionado);
    siv.add_global_callback('r', move |s| desbloquear_ip(s, &jog_r, &reg_r, &sel_r));

    let jog_e = Arc::clone(&jogadores);
    siv.add_global_callback('e', move |s| exportar_logs(s, &jog_e));

    let jog_u = Arc::clone(&jogadores);
    let sel_u = Arc::clone(&selecionado);
    siv.add_global_callback('u', move |s| update_tabela(s, &jog_u, &sel_u));

    update_tabela(&mut siv, &jogadores, &selecionado);
    siv.run();
}
