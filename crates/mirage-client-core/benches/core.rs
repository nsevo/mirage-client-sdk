use criterion::{criterion_group, criterion_main, Criterion};
use mirage_client_core::{make_bearer, ClientConfig, ClientManager, RemoteConfig, Secret};

fn bench_make_bearer(c: &mut Criterion) {
    let secret = Secret::from_bytes(vec![7_u8; 32]).expect("benchmark secret is long enough");
    c.bench_function("make_bearer", |b| {
        b.iter(|| make_bearer(&secret, 1_700_000_000));
    });
}

fn bench_config_validate(c: &mut Criterion) {
    let config = client_config();
    c.bench_function("client_config_validate", |b| {
        b.iter(|| config.validate().expect("benchmark config is valid"));
    });
}

fn bench_manager_status(c: &mut Criterion) {
    let manager = ClientManager::new();
    c.bench_function("client_manager_status", |b| {
        b.iter(|| manager.status());
    });
}

fn client_config() -> ClientConfig {
    ClientConfig {
        server: RemoteConfig {
            address: "example.com:443".to_owned(),
            server_name: "example.com".to_owned(),
            ca_cert: None,
            secret: Secret::from_bytes(vec![7_u8; 32]).expect("benchmark secret is long enough"),
        },
    }
}

criterion_group!(
    benches,
    bench_make_bearer,
    bench_config_validate,
    bench_manager_status
);
criterion_main!(benches);
