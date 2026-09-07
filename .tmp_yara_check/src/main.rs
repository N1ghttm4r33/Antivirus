use std::fs;
fn main() {
    let path = "/media/n1ghtm4r33/DiscoLocal(E)/RustroverProjects/antivirus/data/packers.yarc";
    let bytes = fs::read(path).unwrap();
    match yara_x::Rules::deserialize(&bytes) {
        Ok(r) => println!("OK: {}", r.len()),
        Err(e) => println!("ERR: {e}"),
    }
}
