mod metrics;
mod ui;

use eframe::egui;

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("OpenMacAnalysis")
            .with_inner_size([1180.0, 900.0])
            .with_min_inner_size([720.0, 620.0]),
        ..Default::default()
    };

    eframe::run_native(
        "OpenMacAnalysis",
        options,
        Box::new(|cc| Ok(Box::new(ui::OpenMacApp::new(cc)))),
    )
}
