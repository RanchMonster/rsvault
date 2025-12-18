pub mod core;

#[macro_export]
macro_rules! join {
    ( $starting_dir: expr, $($sub_path:expr),* $(,)? ) => {
        $starting_dir
        $(
            .join($sub_path)
        )*
    };
}
