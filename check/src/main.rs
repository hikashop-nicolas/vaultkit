// Opens a made-up vault with keepass-rs and writes it out again: check IN OUT PASSWORD [KEYFILE]
use keepass::{Database, DatabaseKey};
use std::fs::File;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let mut key = DatabaseKey::new().with_password(&a[3]);
    if let Some(f) = a.get(4) {
        key = key.with_keyfile(&mut File::open(f).unwrap()).unwrap();
    }
    let db = Database::open(&mut File::open(&a[1]).unwrap(), key.clone()).expect("open");
    db.save(&mut File::create(&a[2]).unwrap(), key).expect("save");
}
