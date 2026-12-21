fn main() {
    if std::env::args().any(|arg| arg == "--version" || arg == "-V") {
        println!("starstream-browser {}", starstream_browser::version());
        return;
    }
    println!("starstream-browser {}", starstream_browser::version());
}
